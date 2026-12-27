package engine

import (
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/udp"
	"github.com/wzshiming/bored/internal/ways"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/httpproxy"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/permuteproxy"
	"github.com/wzshiming/socks5"
)

func TestUDPThroughASOCKS5Way(test *testing.T) {
	for _, scenario := range []struct {
		name, scheme, user string
		hop                bool
		nat                string
		// associations are the control connections and relay sockets the base opens: one per session, or per destination.
		associations int
	}{
		{name: "socks5 with auth", scheme: "socks5", user: "user", associations: 1},
		{name: "socks5h", scheme: "socks5h", associations: 1},
		{name: "behind an http hop", scheme: "socks5", hop: true, associations: 1},
		{name: "symmetric", scheme: "socks5", nat: config.UDPNATSymmetric, associations: 2},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			way := startWaySOCKS5(test, scenario.user, "secret")
			proxy := scenario.scheme + "://" + way.address
			if scenario.user != "" {
				proxy = scenario.scheme + "://" + scenario.user + ":secret@" + way.address
			}
			hops := []config.Hop{{proxy}}
			control := way.address
			if scenario.hop {
				hop, err := httpproxy.NewSimpleServer("http://127.0.0.1:0")
				if err != nil {
					test.Fatal(err)
				}
				if err := hop.Start(context.Background()); err != nil {
					test.Fatal(err)
				}
				test.Cleanup(func() { hop.Close() })
				hops, control = append(hops, config.Hop{hop.ProxyURL()}), hop.Address
			}
			base := &controlDialer{}
			listen, registry := udpThrough(test, "socks", hops, base, config.UDP{NAT: scenario.nat})
			client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000}
			conn := udpSession(test, listen, client)
			echoes := assertFullCone(test, conn)
			wantDials := slices.Repeat([]dialed{{network: "tcp", address: control, client: client.String()}}, scenario.associations)
			wantListens := slices.Repeat([]dialed{{network: "udp", address: ":0", client: client.String()}}, scenario.associations)
			if !slices.Equal(base.recorded(), wantDials) || !slices.Equal(base.listened(), wantListens) {
				test.Fatalf("base dials %+v and packet listens %+v, want %+v and %+v", base.recorded(), base.listened(), wantDials, wantListens)
			}
			if scenario.associations == 1 && !scenario.hop {
				payload := int64(len("first") + len("second"))
				snapshot := gather(test, registry).Rules[0]
				if len(snapshot.Targets) != 1 || snapshot.Targets[0].Address != echoes[0].String() || snapshot.Targets[0].Stats.Up != payload || snapshot.Targets[0].Stats.Down != payload {
					test.Fatalf("targets = %+v, want only %s with %d bytes each way", snapshot.Targets, echoes[0], payload)
				}
				if len(snapshot.Connections) != 1 || snapshot.Connections[0].Client != client.String() || snapshot.Connections[0].Target != echoes[0].String() {
					test.Fatalf("connections = %+v, want one from %s to %s", snapshot.Connections, client, echoes[0])
				}
				if stats := snapshot.Forward[0].URLs[0].Stats; stats.Dials != 1 || stats.DialFailures != 0 || stats.Up != payload || stats.Down != payload {
					test.Fatalf("forward hop 0 = %+v, want one dial with %d bytes each way", stats, payload)
				}
			}
			// A datagram from anything but the proxy's relay is skipped.
			foreign, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				test.Fatal(err)
			}
			defer foreign.Close()
			relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base.socket(0).LocalAddr().(*net.UDPAddr).Port}
			if _, err := foreign.WriteTo([]byte("foreign"), relay); err != nil {
				test.Fatal(err)
			}
			if _, err := conn.WriteTo([]byte("third"), echoes[0]); err != nil {
				test.Fatalf("write after a foreign datagram: %v", err)
			}
			guard := time.AfterFunc(ttWait, func() { conn.Close() })
			defer guard.Stop()
			buf := make([]byte, 64)
			if n, source, err := conn.ReadFrom(buf); err != nil || string(buf[:n]) != "third" || source.String() != echoes[0].String() {
				test.Fatalf("read after a foreign datagram = %q from %v, %v; want %q from %s", buf[:n], source, err, "third", echoes[0])
			}
			// Closing the session ends its control connection.
			select {
			case <-way.ended:
				test.Fatal("the proxy's control connection ended while the session was open")
			default:
			}
			if err := conn.Close(); err != nil {
				test.Fatalf("Close = %v, want nil", err)
			}
			select {
			case <-way.ended:
			case <-time.After(ttWait):
				test.Fatalf("the proxy's control connection still open %v after the session closed", ttWait)
			}
		})
	}
}

func TestUDPThroughAnHTTPExitDropsDatagrams(test *testing.T) {
	base := &controlDialer{}
	listen, registry := udpThrough(test, "http", []config.Hop{{"http://127.0.0.1:1"}}, base, config.UDP{})
	conn := udpSession(test, listen, &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000})
	// An http hop carries no UDP, so its dial is refused before any I/O, and not retried.
	if _, err := conn.WriteTo([]byte("x"), testutil.UDPEcho(test)); !errors.Is(err, permuteproxy.ErrUnsupported) {
		test.Fatalf("write through an http exit = %v, want %v", err, permuteproxy.ErrUnsupported)
	}
	if stats := gather(test, registry).Rules[0].Forward[0].URLs[0].Stats; stats.Dials != 1 || stats.DialFailures != 1 {
		test.Fatalf("forward hop 0 = %+v, want one failed dial", stats)
	}
	if dials, listens := base.recorded(), base.listened(); len(dials) != 0 || len(listens) != 0 {
		test.Fatalf("base dials %+v and packet listens %+v, want none", dials, listens)
	}
}

// udpThrough opens the sockets of the captured UDP that goes out by hops over base, with its metrics and by the udp
// settings conf.
func udpThrough(test *testing.T, name string, hops []config.Hop, base *controlDialer, conf config.UDP) (netflow.PacketListener, *metrics.Registry) {
	test.Helper()
	previousNoProxy, previousOnlyProxy := chain.NoProxy, chain.OnlyProxy
	chain.NoProxy, chain.OnlyProxy = nil, nil
	test.Cleanup(func() { chain.NoProxy, chain.OnlyProxy = previousNoProxy, previousOnlyProxy })
	var nodes []metrics.Node
	for _, hop := range ways.Tree((config.Way{Hops: hops})) {
		nodes = append(nodes, metrics.Node{URLs: hop.Hop, Parent: hop.Parent})
	}
	registry := metrics.NewRegistry()
	entry := metrics.Entry{Name: name, Way: nodes}
	registry.Sync([]metrics.Entry{entry})
	rule := registry.Rule(name)
	dialer, err := dial.NewChainDialer(test.Context(), base, value.Nodes(hops), rule.HopWrapper(metrics.Forward))
	if err != nil {
		test.Fatal(err)
	}
	dialer = dial.NewRetryDialer(dialer, dial.DefaultDialRetries, dial.DefaultDialBackoff, nil)
	return udp.Listen(conf, udp.Options{Name: name, Base: base, Dialer: rule.Of(entry).WrapDialer(dialer), HasWay: true, Account: rule.WrapPacketConn}), registry
}

// udpSession opens a UDP session's socket of listen for client, closed when the test ends.
func udpSession(test *testing.T, listen netflow.PacketListener, client net.Addr) net.PacketConn {
	test.Helper()
	conn, err := listen.ListenPacket(netflow.WithClientAddr(context.Background(), client), "udp4", ":0")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { conn.Close() })
	return conn
}

type dialed struct{ network, address, client string }

// controlDialer dials and listens for real, or fails dials with refuse unless nil, and records each dial and packet
// listen with the address of its client.
type controlDialer struct {
	refuse  error
	mu      sync.Mutex
	dials   []dialed
	listens []dialed
	sockets []net.PacketConn
}

func (dialer *controlDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer.mu.Lock()
	dialer.dials = append(dialer.dials, dialed{network: network, address: address, client: testutil.ClientAddr(ctx)})
	dialer.mu.Unlock()
	if dialer.refuse != nil {
		return nil, dialer.refuse
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func (dialer *controlDialer) recorded() []dialed {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	return slices.Clone(dialer.dials)
}

func (dialer *controlDialer) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return (&net.ListenConfig{}).Listen(ctx, network, address)
}

func (dialer *controlDialer) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	dialer.mu.Lock()
	dialer.listens = append(dialer.listens, dialed{network: network, address: address, client: testutil.ClientAddr(ctx)})
	dialer.sockets = append(dialer.sockets, conn)
	dialer.mu.Unlock()
	return conn, nil
}

func (dialer *controlDialer) listened() []dialed {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	return slices.Clone(dialer.listens)
}

// socket is the packet socket the base opened at index.
func (dialer *controlDialer) socket(index int) net.PacketConn {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	return dialer.sockets[index]
}

// assertFullCone writes from conn to two echo servers, wants each echo back from its source, and returns them in order.
func assertFullCone(test *testing.T, conn net.PacketConn) []*net.UDPAddr {
	test.Helper()
	var targets []*net.UDPAddr
	want := map[string]string{}
	for _, payload := range []string{"first", "second"} {
		echo := testutil.UDPEcho(test)
		targets = append(targets, echo)
		want[echo.String()] = payload
		if _, err := conn.WriteTo([]byte(payload), echo); err != nil {
			test.Fatalf("write to %s: %v", echo, err)
		}
	}
	type echo struct {
		source  net.Addr
		payload string
		err     error
	}
	// A proxy's packet conn may ignore read deadlines, so the wait ends by closing conn.
	echoes := make(chan echo, len(want))
	go func() {
		buf := make([]byte, 64)
		for range len(want) {
			n, source, err := conn.ReadFrom(buf)
			echoes <- echo{source: source, payload: string(buf[:n]), err: err}
			if err != nil {
				return
			}
		}
	}()
	got := map[string]string{}
	timeout := time.After(ttWait)
	for range len(want) {
		select {
		case echo := <-echoes:
			if echo.err != nil {
				test.Fatalf("read echoes %v: %v, want %v", got, echo.err, want)
			}
			addr, ok := echo.source.(*net.UDPAddr)
			if !ok {
				test.Fatalf("echo source %v is a %T, want a *net.UDPAddr", echo.source, echo.source)
			}
			got[addr.String()] = echo.payload
		case <-timeout:
			conn.Close()
			test.Fatalf("read echoes %v: none more within %v, want %v", got, ttWait, want)
		}
	}
	if !reflect.DeepEqual(got, want) {
		test.Fatalf("echoes by source %v, want %v", got, want)
	}
	return targets
}

// waySOCKS5 is a SOCKS5 proxy with UDP ASSOCIATE at address recording the target socket of each association it
// serves; ended closes once a client connection ends.
type waySOCKS5 struct {
	address      string
	ended        chan struct{}
	endOnce      sync.Once
	mu           sync.Mutex
	associations []*wayAssociation
}

func (way *waySOCKS5) recorded() []*wayAssociation {
	way.mu.Lock()
	defer way.mu.Unlock()
	return slices.Clone(way.associations)
}

// wayAssociation is an association's target socket recording its destinations; closed closes on its first Close.
type wayAssociation struct {
	net.PacketConn
	mu           sync.Mutex
	destinations []string
	closed       chan struct{}
	once         sync.Once
}

func (association *wayAssociation) WriteTo(p []byte, addr net.Addr) (int, error) {
	association.mu.Lock()
	if !slices.Contains(association.destinations, addr.String()) {
		association.destinations = append(association.destinations, addr.String())
	}
	association.mu.Unlock()
	return association.PacketConn.WriteTo(p, addr)
}

func (association *wayAssociation) Close() error {
	association.once.Do(func() { close(association.closed) })
	return association.PacketConn.Close()
}

func (association *wayAssociation) sent() []string {
	association.mu.Lock()
	defer association.mu.Unlock()
	return slices.Clone(association.destinations)
}

// startWaySOCKS5 serves SOCKS5 with UDP ASSOCIATE on IPv4 loopback until the test ends, asking for user and password
// unless user is empty.
func startWaySOCKS5(test *testing.T, user, password string) *waySOCKS5 {
	test.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { listener.Close() })
	way := &waySOCKS5{address: listener.Addr().String(), ended: make(chan struct{})}
	server := socks5.NewServer()
	if user != "" {
		server.Authentication = socks5.UserAuth(user, password)
	}
	server.ProxyOutgoingListenPacket = func(ctx context.Context, network, address string) (net.PacketConn, error) {
		conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
		if err != nil {
			return nil, err
		}
		association := &wayAssociation{PacketConn: conn, closed: make(chan struct{})}
		way.mu.Lock()
		way.associations = append(way.associations, association)
		way.mu.Unlock()
		return association, nil
	}
	go server.Serve(&endListener{Listener: listener, way: way})
	return way
}

// endListener closes its way's ended when a Read of any accepted connection fails.
type endListener struct {
	net.Listener
	way *waySOCKS5
}

func (listener *endListener) Accept() (net.Conn, error) {
	conn, err := listener.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &endConn{Conn: conn, way: listener.way}, nil
}

type endConn struct {
	net.Conn
	way *waySOCKS5
}

func (conn *endConn) Read(p []byte) (int, error) {
	n, err := conn.Conn.Read(p)
	if err != nil {
		conn.way.endOnce.Do(func() { close(conn.way.ended) })
	}
	return n, err
}
