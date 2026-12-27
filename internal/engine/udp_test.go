package engine

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/netflow"

	netrule "github.com/wzshiming/netflow/rule"
)

func TestUDPNAT(test *testing.T) {
	socksHops := []config.Hop{{"socks5://127.0.0.1:1"}}
	for _, scenario := range []struct {
		name           string
		hops           []config.Hop
		nat            string
		envNo, envOnly string
		noProxy        []string
		// proxy opens the sessions of the SOCKS5 clients of a proxy, rather than those the TUN or TPROXY captures.
		proxy     bool
		symmetric bool
	}{
		{name: "full cone", hops: socksHops, nat: config.UDPNATFullCone},
		{name: "full cone over a NO_PROXY list", hops: socksHops, nat: config.UDPNATFullCone, envNo: "192.0.2.1"},
		{name: "symmetric", hops: socksHops, nat: config.UDPNATSymmetric, symmetric: true},
		// Shunted ways stay symmetric by default.
		{name: "NO_PROXY list", hops: socksHops, envNo: "192.0.2.1", symmetric: true},
		{name: "ONLY_PROXY list", hops: socksHops, envOnly: "192.0.2.1", symmetric: true},
		{name: "no_proxy wildcard", hops: socksHops, noProxy: []string{"*"}, symmetric: true},
		{name: "no_proxy IP with port", hops: socksHops, noProxy: []string{"192.0.2.1:53"}, symmetric: true},
		{name: "no_proxy IPs, CIDRs and domains", hops: socksHops, noProxy: []string{"10.0.0.0/8", "192.0.2.1", "example.com", "*.example.net", "example.org:53", "192.0.2.2/path"}},
		{name: "no way with NO_PROXY list", envNo: "192.0.2.1"},
		// Any no_proxy entry can match the destination of a SOCKS5 association, a domain as an IP.
		{name: "proxy no_proxy IPs, CIDRs and domains", hops: socksHops, proxy: true, noProxy: []string{"10.0.0.0/8", "192.0.2.1", "example.com", "*.example.net", "example.org:53", "192.0.2.2/path"}, symmetric: true},
		{name: "proxy full cone over a no_proxy list", hops: socksHops, proxy: true, nat: config.UDPNATFullCone, noProxy: []string{"example.com"}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			envShuntSetenv(test, scenario.envNo, scenario.envOnly)
			direct := &ttEchoSockets{}
			r := rule{Name: "shunt", Way: config.Way{Hops: scenario.hops}}
			assembled := &assembly{conf: &config.Config{UDP: config.UDP{NAT: scenario.nat}}, base: outbound.New(&controlDialer{}, direct)}
			shunted := noproxy.MatchesCaptured(scenario.noProxy)
			client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000}
			if scenario.proxy {
				shunted = len(scenario.noProxy) != 0
				client = &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 50000}
			}
			dialer := &ttEchoDialer{}
			assertFullCone(test, udpSession(test, assembled.packets(r, dialer, nil, shunted), client))
			dials := dialer.dialed()
			if got := len(dials) == 2; got != scenario.symmetric {
				test.Fatalf("UDP symmetric = %v with dials %v, want %v", got, dials, scenario.symmetric)
			}
			if !scenario.symmetric && !scenario.proxy {
				ttAssertNoProxySkipsCaptured(test, scenario.noProxy)
			}
			opened := direct.opened.Load()
			if wayless := len(scenario.hops) == 0; wayless != (opened == 1 && len(dials) == 0) {
				test.Fatalf("%d sockets opened from this machine with dials %v, want them of the rule without a way alone", opened, dials)
			}
		})
	}
}

// ttAssertNoProxySkipsCaptured fails when the no_proxy matcher sends an address the TUN rules capture direct: the
// rules let the flows to the narrow networks of no_proxy through before the way sees them, though the TUN routes them.
func ttAssertNoProxySkipsCaptured(test *testing.T, noProxy []string) {
	test.Helper()
	matcher := hostmatcher.NewMatcher(noProxy)
	rules, sets := tun.PlanOf(config.TUN{}, capture.Facts{NoProxy: noProxy}).Decide()
	for _, address := range []string{"10.1.2.3:53", "192.0.2.1:53", "192.0.2.2:53", "198.51.100.1:53", "[2001:db8::1]:53"} {
		traffic := netrule.Traffic{Network: netrule.UDP, Dst: netip.MustParseAddrPort(address)}
		if netrule.Decide(rules, sets, traffic) == netrule.Capture && matcher.Match(address) {
			test.Fatalf("no_proxy %q matches captured %s", noProxy, address)
		}
	}
}

// ttWayShapes are the shapes of a way and what the UDP that goes out by it does in proxy mode: through the way, or directly.
var ttWayShapes = []struct {
	name  string
	way   config.Way
	proxy string
}{
	{name: "hops", way: config.Way{Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}, proxy: config.UDPModeProxy},
	{name: "routes", way: config.Way{Routes: []config.Route{{Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}}}, proxy: config.UDPModeProxy},
	{name: "hops and routes", way: config.Way{Hops: []config.Hop{{"socks5://127.0.0.1:1"}}, Routes: []config.Route{{Action: config.ActionReject}}}, proxy: config.UDPModeProxy},
	{name: "no way", proxy: config.UDPModeDirect},
}

func TestUDPModes(test *testing.T) {
	for _, shape := range ttWayShapes {
		for _, settings := range []config.UDP{
			{},
			{Mode: config.UDPModeProxy},
			{NAT: config.UDPNATSymmetric},
			{NAT: config.UDPNATFullCone},
			{Mode: config.UDPModeDirect},
			{Mode: config.UDPModeDirect, NAT: config.UDPNATSymmetric},
			{Mode: config.UDPModeBlock, NAT: config.UDPNATSymmetric},
		} {
			test.Run(shape.name+" "+cmp.Or(settings.Mode, "absent")+" "+cmp.Or(settings.NAT, "default"), func(test *testing.T) {
				envShuntSetenv(test, "", "")
				r := rule{Name: "proxy", Way: shape.way}
				registry := metrics.NewRegistry()
				registry.Sync(countedOf([]rule{r}, &config.Config{}))
				base, direct, dialer := &controlDialer{}, &ttEchoSockets{}, &ttEchoDialer{}
				assembled := &assembly{conf: &config.Config{UDP: settings}, base: outbound.New(base, direct)}
				listen := assembled.packets(r, dialer, registry.Rule(r.Name), false)
				client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 2), Port: 50000}
				conn, err := listen.ListenPacket(netflow.WithClientAddr(context.Background(), client), "udp4", ":0")
				mode := settings.Mode
				if mode == "" || mode == config.UDPModeProxy {
					mode = shape.proxy
				}
				if mode == config.UDPModeBlock {
					if err == nil {
						conn.Close()
					}
					if err == nil || err.Error() != "proxy blocks UDP" {
						test.Fatalf("ListenPacket error = %v, want it refused as blocked", err)
					}
					if direct.opened.Load() != 0 || len(dialer.dialed()) != 0 || len(base.recorded()) != 0 || len(base.listened()) != 0 {
						test.Fatalf("Direct sockets %d, way dials %v, base dials %v and listens %v; want none", direct.opened.Load(), dialer.dialed(), base.recorded(), base.listened())
					}
					return
				}
				if err != nil {
					test.Fatal(err)
				}
				test.Cleanup(func() { conn.Close() })
				echoes := assertFullCone(test, conn)
				// Routes decide each destination, whatever udp.nat.
				symmetric := settings.NAT == config.UDPNATSymmetric || mode == config.UDPModeProxy && len(shape.way.Routes) != 0
				var wantDirect, wantDials int
				var wantBase []dialed
				switch {
				case mode == config.UDPModeProxy && symmetric:
					wantDials = 2
				case mode == config.UDPModeProxy:
					wantDials = 1
				case symmetric:
					// Each destination is dialed on its own goroutine, so the dials come in any order.
					wantBase = []dialed{{network: "udp", address: echoes[0].String(), client: client.String()}, {network: "udp", address: echoes[1].String(), client: client.String()}}
				default:
					wantDirect = 1
				}
				byAddress := func(a, b dialed) int { return cmp.Compare(a.address, b.address) }
				slices.SortFunc(wantBase, byAddress)
				dials := base.recorded()
				slices.SortFunc(dials, byAddress)
				if int(direct.opened.Load()) != wantDirect || len(dialer.dialed()) != wantDials || !slices.Equal(dials, wantBase) {
					test.Fatalf("Direct sockets %d, way dials %v and base dials %+v; want %d Direct, %d way dials, base dials %+v", direct.opened.Load(), dialer.dialed(), dials, wantDirect, wantDials, wantBase)
				}
				if connections := registry.Connections(""); mode == config.UDPModeDirect && (len(connections) != 1 || connections[0].Client != client.String()) {
					test.Fatalf("connections = %+v, want the session from %s", connections, client)
				}
			})
		}
	}
}

// ttEchoSockets opens each session's socket as a ttEchoConn, and counts them.
type ttEchoSockets struct{ opened atomic.Int32 }

func (sockets *ttEchoSockets) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	sockets.opened.Add(1)
	return ttNewEchoConn(), nil
}

// ttEchoConn is an in-memory UDP socket on which each datagram comes back from the address it was sent to.
type ttEchoConn struct {
	net.PacketConn
	replies chan ttDatagram
	closed  chan struct{}
	once    sync.Once
}

type ttDatagram struct {
	payload []byte
	source  net.Addr
}

func ttNewEchoConn() *ttEchoConn {
	return &ttEchoConn{replies: make(chan ttDatagram, 8), closed: make(chan struct{})}
}

func (conn *ttEchoConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn.replies <- ttDatagram{payload: slices.Clone(p), source: addr}
	return len(p), nil
}

func (conn *ttEchoConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case datagram := <-conn.replies:
		return copy(p, datagram.payload), datagram.source, nil
	case <-conn.closed:
		return 0, nil, net.ErrClosed
	}
}

func (conn *ttEchoConn) Close() error {
	conn.once.Do(func() { close(conn.closed) })
	return nil
}

func (conn *ttEchoConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

// ttEchoDialer dials each address as a ttDialedEcho and records the addresses.
type ttEchoDialer struct {
	mu        sync.Mutex
	addresses []string
}

func (dialer *ttEchoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	remote, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	conn := ttDialedEcho{ttEchoConn: ttNewEchoConn(), remote: remote}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	dialer.addresses = append(dialer.addresses, address)
	return conn, nil
}

func (dialer *ttEchoDialer) dialed() []string {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	return slices.Clone(dialer.addresses)
}

// ttDialedEcho is a ttEchoConn dialed to remote: it can address any destination, and Write and Read are with remote.
type ttDialedEcho struct {
	*ttEchoConn
	remote net.Addr
}

func (conn ttDialedEcho) Write(p []byte) (int, error) { return conn.WriteTo(p, conn.remote) }

func (conn ttDialedEcho) Read(p []byte) (int, error) {
	n, _, err := conn.ReadFrom(p)
	return n, err
}

func (conn ttDialedEcho) RemoteAddr() net.Addr { return conn.remote }
