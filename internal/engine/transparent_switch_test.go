package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/dns/resolver"

	netdns "github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/permuteproxy"
	"golang.org/x/net/dns/dnsmessage"

	_ "github.com/wzshiming/permuteproxy/protocols/quic"

	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"
	systun "github.com/wzshiming/tun"
)

// ttUDPPath is the path of the datagrams of the runtime to a server: cut loses those of the sockets seen so far, as a
// capture that comes up takes the sockets that were open before it.
type ttUDPPath struct {
	front *net.UDPConn
	to    netip.AddrPort
	mu    sync.Mutex
	backs map[netip.AddrPort]*net.UDPConn
	lost  map[netip.AddrPort]bool
}

func ttNewUDPPath(test *testing.T, to netip.AddrPort) *ttUDPPath {
	test.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		test.Fatal(err)
	}
	path := &ttUDPPath{front: front, to: to, backs: map[netip.AddrPort]*net.UDPConn{}, lost: map[netip.AddrPort]bool{}}
	test.Cleanup(func() {
		front.Close()
		path.mu.Lock()
		defer path.mu.Unlock()
		for _, back := range path.backs {
			back.Close()
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, source, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Windows reports the ICMP error of a datagram sent to a socket since closed.
				continue
			}
			if back := path.back(source); back != nil {
				back.Write(buf[:n])
			}
		}
	}()
	return path
}

// back is the socket that carries the datagrams of source to the server, nil once they are lost.
func (path *ttUDPPath) back(source netip.AddrPort) *net.UDPConn {
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.lost[source] {
		return nil
	}
	if back := path.backs[source]; back != nil {
		return back
	}
	back, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(path.to))
	if err != nil {
		return nil
	}
	path.backs[source] = back
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			path.mu.Lock()
			lost := path.lost[source]
			path.mu.Unlock()
			if !lost {
				path.front.WriteToUDPAddrPort(buf[:n], source)
			}
		}
	}()
	return back
}

func (path *ttUDPPath) cut() {
	path.mu.Lock()
	defer path.mu.Unlock()
	for source := range path.backs {
		path.lost[source] = true
	}
}

// ttEchoThrough has the HTTP listener at address tunnel to target, an echo, within a time that a dial which waits for
// a dead connection to time out exceeds.
func ttEchoThrough(test *testing.T, address, target string) {
	test.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		test.Fatalf("CONNECT %s: %v", target, err)
	}
	if response.StatusCode != http.StatusOK {
		test.Fatalf("CONNECT %s: %s", target, response.Status)
	}
	io.WriteString(conn, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "ping" {
		test.Fatalf("echo of %s = %q, %v", target, got, err)
	}
}

// ttGatedTPROXY starts each capture only once open is received from.
type ttGatedTPROXY struct {
	*capturetest.TProxy
	open <-chan struct{}
}

func (gated *ttGatedTPROXY) Start(ctx context.Context, opts capture.TProxyOptions) (capture.TProxyCapture, error) {
	select {
	case <-gated.open:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return gated.TProxy.Start(ctx, opts)
}

// TestACaptureThatComesUpDuringAReloadTakesItsRules has TPROXY, still opening when a reload starts, come up while the
// reload changes the TUN: it must not go on with the rules of before.
func TestACaptureThatComesUpDuringAReloadTakesItsRules(test *testing.T) {
	conf := &config.Config{TUN: config.TUN{Enabled: true}, TPROXY: config.TPROXY{Enabled: true}}
	fake := &capturetest.TProxy{}
	app := ttNewTransparentApp(test, conf, &capturetest.TUNOpener{}, fake)
	open := make(chan struct{})
	app.tproxy = &ttGatedTPROXY{TProxy: fake, open: open}
	app.reconfigureTUN = func(context.Context, *systun.Device, systun.Config) ([]string, error) {
		close(open)
		ttWaitStatus(test, app, func(status entry.Status) bool { return ttRule(status, sections.EntryTPROXY).Running })
		return nil, nil
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	ttWaitStatus(test, app, ttTUNRuns)
	conf.TUN.Rules = []string{"pass->10.0.0.0/8", "tcp", "udp"}
	conf.TPROXY.Rules = []string{"tcp->5.6.7.0/24"}
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	ttWaitStatus(test, app, func(status entry.Status) bool { return ttRule(status, sections.EntryTPROXY).Running })
	runs, _, _ := fake.Counts()
	if rules := fake.Request(runs - 1).Rules; runs != 2 || len(rules) != 1 || rules[0].String() != "tcp->5.6.7.0/24" {
		test.Fatalf("TPROXY started %d times, last with %v; want twice, with the rules of the reload", runs, rules)
	}
}

// TestCaptureSwitchKeepsEveryExit switches between TPROXY, the TUN and both while a proxy with several
// exits serves, and dials through each before the capture is up, as clients of its listener do, and after it: an exit
// that keeps one connection for all, over QUIC here, must not go on with the one the capture took.
func TestCaptureSwitchKeepsEveryExit(test *testing.T) {
	echo := testutil.TCPEcho(test)
	upstream := permuteproxy.NetworkFuncs{DialContextFunc: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, echo.String())
	}}
	serve := func(uri string) {
		parsed, err := permuteproxy.ParseURI(uri)
		if err != nil {
			test.Fatal(err)
		}
		server, err := permuteproxy.ServerEngine{Upstream: upstream}.Server(parsed)
		if err != nil {
			test.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			server.Run(ctx)
		}()
		test.Cleanup(func() {
			stop()
			server.Close()
			<-done
		})
	}
	quicAddress, socksAddress := testutil.ReservePort(test), testutil.ReservePort(test)
	serve("socks5+quic://" + quicAddress + "?tls_self_signed=1")
	serve("socks5://" + socksAddress)
	path := ttNewUDPPath(test, netip.MustParseAddrPort(quicAddress))

	port, address := ttFreePort(test)
	exits := map[string]string{
		"192.0.2.1": "socks5+quic://" + path.front.LocalAddr().String() + "?tls_skip_verify=1",
		"192.0.2.2": "socks5://" + socksAddress,
	}
	var way config.Way
	for host, uri := range exits {
		way.Routes = append(way.Routes, config.Route{
			Match: config.Match{Kinds: map[string][]string{"ip": {host}}},
			Hops:  []config.Hop{{uri}},
		})
	}
	fake := &capturetest.TProxy{}
	app := ttNewTransparentApp(test, &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(port, "exits"))},
		TUN:     config.TUN{ForwardWay: "exits"},
		TPROXY:  config.TPROXY{ForwardWay: "exits"},
		Ways:    []config.Way{testutil.Named("exits", way)},
	}, &capturetest.TUNOpener{}, fake)
	open := make(chan struct{})
	app.tproxy = &ttGatedTPROXY{TProxy: fake, open: open}
	// The capture takes the sockets of before, as where they cannot be told apart from others late.
	app.sockets.Adapt = func(_ syscall.Conn, _ string, _ netip.AddrPort, escapes outbound.Escapes) error {
		if escapes.TProxy {
			return errors.ErrUnsupported
		}
		return nil
	}
	ttStart(test, app)
	var before struct{ tun, tproxy bool }
	for _, on := range []struct{ tun, tproxy bool }{{tproxy: true}, {tun: true, tproxy: true}, {tun: true}, {tproxy: true}} {
		// What gives way to TPROXY goes on until that is up, and the reload with it.
		applied := make(chan error, 1)
		go func() {
			applied <- app.set(test, func(conf *config.Config) { conf.TUN.Enabled, conf.TPROXY.Enabled = on.tun, on.tproxy })
		}()
		// One that runs already goes on.
		if on.tproxy && !before.tproxy {
			ttWaitStatus(test, app, func(status entry.Status) bool { return ttRule(status, sections.EntryTPROXY).Name != "" })
			for host := range exits {
				ttEchoThrough(test, address, host+":443")
			}
			path.cut()
			open <- struct{}{}
		}
		if err := <-applied; err != nil {
			test.Fatal(err)
		}
		ttWaitStatus(test, app, func(status entry.Status) bool {
			return ttRule(status, "alpha").Running && ttTUNRuns(status) == on.tun && ttTPROXYRuns(status) == on.tproxy
		})
		for host := range exits {
			ttEchoThrough(test, address, host+":443")
		}
		before = on
	}
}

// TestCapturesTakeEachOthersPlace holds a connection of a proxy over a hop while captures change places: it goes on, as do
// the proxy and the hop, whichever runs, and one gives way only once the other is up.
func TestCapturesTakeEachOthersPlace(test *testing.T) {
	port, address := ttFreePort(test)
	fake, opener := &capturetest.TProxy{}, &capturetest.TUNOpener{}
	app := ttNewTransparentApp(test, &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(port, "out"))},
		TUN:     config.TUN{Enabled: true},
		Ways:    []config.Way{testutil.Named("out", config.Way{Hops: []config.Hop{{exitProxy(test, "a")}}})},
	}, opener, fake)
	var asked []outbound.Escapes
	var mu sync.Mutex
	app.sockets.Adapt = func(_ syscall.Conn, _ string, _ netip.AddrPort, escapes outbound.Escapes) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, escapes)
		return nil
	}
	ttStart(test, app)
	conn, _ := tunnelThrough(test, address)
	before := ttRuntimes(app)["alpha"]
	for _, on := range []struct{ tun, tproxy bool }{{tproxy: true}, {tun: true, tproxy: true}, {tun: true}, {tproxy: true}, {tun: true}, {}} {
		if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled, conf.TPROXY.Enabled = on.tun, on.tproxy }); err != nil {
			test.Fatal(err)
		}
		ttWaitStatus(test, app, func(status entry.Status) bool {
			return ttTUNRuns(status) == on.tun && ttTPROXYRuns(status) == on.tproxy
		})
		assertTunnelEcho(test, conn, conn, "still on\n")
		if got := app.tunRoutes.Load().IsEmpty(); got == on.tun {
			test.Fatalf("with %+v, the sockets are kept off no TUN = %v", on, got)
		}
		if after := ttRuntimes(app)["alpha"]; after != before {
			test.Fatalf("with %+v, the proxy was started anew", on)
		}
		mu.Lock()
		if last := asked[len(asked)-1]; (on.tun || on.tproxy) && (last.TProxy != on.tproxy || on.tun && last.Routes.IsEmpty()) {
			test.Fatalf("with %+v, the sockets of before are made to escape %+v", on, last)
		}
		mu.Unlock()
	}
}

// TestFakeIPTurnedOffLeavesTheCaptureAsItIs turns fake IP off while the TUN runs: its domains get real addresses, and the TUN
// keeps the route of those it gave, with nothing of it changed, until nothing used them for a while.
func TestFakeIPTurnedOffLeavesTheCaptureAsItIs(test *testing.T) {
	ranges := netip.MustParsePrefix("203.0.114.0/24")
	conf := &config.Config{TUN: config.TUN{Enabled: true, Rules: []string{"tcp->@fake_ip", "udp->@fake_ip", "tcp->1.1.1.0/24"}}}
	conf.DNS.FakeIP.Enabled, conf.DNS.FakeIP.Ranges = true, []string{ranges.String()}
	app := ttNewTransparentApp(test, conf, &capturetest.TUNOpener{}, &capturetest.TProxy{})
	app.fake.Linger = time.Second
	reconfigured := &capturetest.Reconfigurer{}
	app.reconfigureTUN = reconfigured.Reconfigure
	ttStart(test, app)
	ttWaitStatus(test, app, ttTUNRuns)
	pool := app.fake.Load()
	asker, servers := &fakeip.Asker{}, &fakeip.Servers{}
	asker.Take(servers)
	answers := pool.Answering(asker, servers)(netdns.ResolverFunc(func(context.Context, *netdns.Query) ([]byte, error) { return nil, nil }))
	ask := func() []netip.Addr {
		test.Helper()
		query, err := resolver.NewQuery(1, "a.example", dnsmessage.TypeA)
		if err != nil {
			test.Fatal(err)
		}
		reply, err := answers.Resolve(test.Context(), &netdns.Query{Message: query})
		if err != nil {
			test.Fatal(err)
		}
		if reply == nil {
			return nil
		}
		addrs, _, err := resolver.Addresses(reply, dnsmessage.TypeA)
		if err != nil {
			test.Fatal(err)
		}
		return addrs
	}
	given := ask()
	if len(given) != 1 {
		test.Fatalf("a.example is answered with %v, want a fake address", given)
	}
	capture := app.tunCapture
	if err := app.set(test, func(conf *config.Config) { conf.DNS.FakeIP.Enabled = false }); err != nil {
		test.Fatal(err)
	}
	if got := ask(); got != nil {
		test.Fatalf("a.example is still answered with %v", got)
	}
	if calls := reconfigured.Calls(); len(calls) != 0 || app.fake.Load() != pool || !pool.Contains(given[0]) || !app.tunRoutes.Load().Contains(given[0]) {
		test.Fatalf("the TUN was given %+v, want it as it is, with %s served", calls, given[0])
	}
	ttWaitUntil(test, "the TUN to leave the addresses of before", func() bool {
		calls := reconfigured.Calls()
		return len(calls) == 1 && !slices.ContainsFunc(calls[0].Routes, ranges.Overlaps)
	})
	if app.applyMu.Lock(); app.tunCapture != capture {
		test.Error("the TUN was opened anew")
	}
	app.applyMu.Unlock()
}
