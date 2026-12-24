package engine

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"

	netrule "github.com/wzshiming/netflow/rule"

	systun "github.com/wzshiming/tun"
	"github.com/wzshiming/tun/bypass"
)

// ttTUNAddresses and ttTUNMTU are what every TUN is opened with.
var ttTUNAddresses = []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30"), netip.MustParsePrefix("fd00:6a77:7761::1/64")}

const ttTUNMTU = 9000

// ttWait bounds every wait of the tests.
const ttWait = 5 * time.Second

// ttTUNName is the interface name every TUN is opened with.
func ttTUNName() string {
	if runtime.GOOS == "windows" {
		return "JumpWay"
	}
	return "jumpway"
}

// ttSelectTUNOptions starts an app of conf, turns its TUN on and returns the options the TUN was served with. packets,
// if any, open its sockets off the TUN.
func ttSelectTUNOptions(test *testing.T, conf *config.Config, packets ...netflow.PacketListener) (*testApp, capture.Options) {
	test.Helper()
	served := make(chan capture.Options, 1)
	app, recorder := ttNewTUNApp(test, conf, &capturetest.TUNOpener{})
	if len(packets) != 0 {
		recorder.packets = packets[0]
	}
	// Records the stack conf asks for, before the app of ttNewTUNApp serves the fake device with gVisor.
	serve := app.serveTUN
	app.serveTUN = func(ctx context.Context, opts capture.Options) error {
		select {
		case served <- opts:
		default:
		}
		return serve(ctx, opts)
	}
	ttStart(test, app)
	app.set(test, func(conf *config.Config) { conf.TUN.Enabled = true })
	var opts capture.Options
	select {
	case opts = <-served:
	case <-time.After(ttWait):
		test.Fatal("no TUN served")
	}
	return app, opts
}

// ttBypassRecorder is what escapes the TUN of an app: it dials for real, and records the routes it is made for, every
// address it connects to and how many sockets it opens.
type ttBypassRecorder struct {
	// packets, unless nil, open the sockets.
	packets netflow.PacketListener

	mu       sync.Mutex
	captures [][]netip.Prefix
	dialed   []string
	sockets  int
}

// base is an app.bypass. It records the routes as they are when it is made.
func (recorder *ttBypassRecorder) base(routes func() netset.Prefixes) outbound.Base {
	recorder.mu.Lock()
	recorder.captures = append(recorder.captures, routes().Prefixes())
	recorder.mu.Unlock()
	packets := recorder.packets
	if packets == nil {
		packets = bypass.NewPacketListener(routes)
	}
	return outbound.New(&net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		recorder.mu.Lock()
		recorder.dialed = append(recorder.dialed, address)
		recorder.mu.Unlock()
		return nil
	}}, &ttBypassSockets{PacketListener: packets, recorder: recorder})
}

// ttBypassSockets counts the sockets it opens.
type ttBypassSockets struct {
	netflow.PacketListener
	recorder *ttBypassRecorder
}

func (sockets *ttBypassSockets) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	sockets.recorder.mu.Lock()
	sockets.recorder.sockets++
	sockets.recorder.mu.Unlock()
	return sockets.PacketListener.ListenPacket(ctx, network, address)
}

func (recorder *ttBypassRecorder) recorded() ([][]netip.Prefix, []string) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	return slices.Clone(recorder.captures), slices.Clone(recorder.dialed)
}

// opened is how many sockets were opened off the TUN.
func (recorder *ttBypassRecorder) opened() int {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	return recorder.sockets
}

// ttNewTUNApp is newTestApp with opener as its TUN and a ttBypassRecorder as what escapes it, so no test opens a real TUN
// or binds to an interface. Its devices are served with the gVisor stack whatever the config's: the mixed stack hands TCP
// to the system's stack through the device's address, which a fake device has none of. The e2e tests serve a real TUN with
// each stack.
func ttNewTUNApp(test *testing.T, conf *config.Config, opener *capturetest.TUNOpener) (*testApp, *ttBypassRecorder) {
	test.Helper()
	app := newTestApp(test, conf)
	app.bypassed = &ttBypassRecorder{}
	app.bypass = app.bypassed.base
	app.openTUN = opener.Open
	app.serveTUN = func(ctx context.Context, opts capture.Options) error {
		opts.Stack = systun.StackGVisor
		return capture.Serve(ctx, opts)
	}
	return app, app.bypassed
}

// ttStart reloads app and waits for every rule to run.
func ttStart(test *testing.T, app *testApp) entry.Status {
	test.Helper()
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := ttWaitStatus(test, app, func(status entry.Status) bool {
		for _, rule := range status.Rules {
			if !rule.Running {
				return false
			}
		}
		return len(status.Rules) != 0
	})
	return status
}

// ttFreePort returns a loopback port nothing listens on, and its address.
func ttFreePort(test *testing.T) (uint32, string) {
	test.Helper()
	listener := occupyPort(test)
	if err := listener.Close(); err != nil {
		test.Fatal(err)
	}
	return uint32(listener.Addr().(*net.TCPAddr).Port), listener.Addr().String()
}

func ttWaitStatus(test *testing.T, app *testApp, ready func(entry.Status) bool) entry.Status {
	test.Helper()
	deadline := time.Now().Add(ttWait)
	for {
		status := app.Status()
		if ready(status) {
			return status
		}
		if time.Now().After(deadline) {
			test.Fatalf("status did not converge: %+v", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func ttWaitUntil(test *testing.T, what string, ready func() bool) {
	test.Helper()
	deadline := time.Now().Add(ttWait)
	for !ready() {
		if time.Now().After(deadline) {
			test.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ttTUNRoutes is what the runtime routes by default for addresses, tun's default routes less the wide reserved
// blocks and the wide networks of bypass, see ttWide.
func ttTUNRoutes(addresses []netip.Prefix, bypass ...string) []netip.Prefix {
	prefixes := netrule.ReservedPrefixes()
	for _, network := range bypass {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	return systun.DefaultRoutes(addresses).Difference(ttWide(prefixes...)).Prefixes()
}

// ttWide are the prefixes a rule that lets all their traffic through keeps from the routes of the TUN, those of at most
// 16 bits of IPv4 and 48 of IPv6: a narrower one stays routed, and the rules let its flows through off the TUN.
func ttWide(prefixes ...netip.Prefix) netset.Prefixes {
	return netset.PrefixesOf(slices.DeleteFunc(slices.Clone(prefixes), func(prefix netip.Prefix) bool {
		return prefix.Addr().Is4() && prefix.Bits() > 16 || prefix.Addr().Is6() && prefix.Bits() > 48
	})...)
}

// ttConnectProxy is a loopback HTTP proxy that records the target of each CONNECT and answers it with an empty tunnel.
type ttConnectProxy struct {
	addr string
	mu   sync.Mutex
	seen []string
}

func ttConnectRecorder(test *testing.T) *ttConnectProxy {
	test.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { listener.Close() })
	proxy := &ttConnectProxy{addr: listener.Addr().String()}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				proxy.mu.Lock()
				proxy.seen = append(proxy.seen, request.Host)
				proxy.mu.Unlock()
				io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
			}()
		}
	}()
	return proxy
}

func (proxy *ttConnectProxy) targets() []string {
	proxy.mu.Lock()
	defer proxy.mu.Unlock()
	return slices.Clone(proxy.seen)
}
