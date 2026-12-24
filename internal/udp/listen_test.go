package udp

import (
	"cmp"
	"context"
	"errors"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/netflow"
)

// A UDP session hands its client on as netflow carries it, so that its traffic is attributed to its process.
func TestListenPassesClientAddr(t *testing.T) {
	captured := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000}
	for _, scenario := range []struct {
		name string
		ctx  context.Context
		want dialed
	}{
		{name: "captured flow", ctx: netflow.WithClientAddr(context.Background(), captured), want: dialed{network: "udp4", address: ":0", client: captured.String()}},
		{name: "no client", ctx: context.Background(), want: dialed{network: "udp4", address: ":0"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var got dialed
			listen := Listen(config.UDP{}, Options{Direct: listenPacket(func(ctx context.Context, network, address string) (net.PacketConn, error) {
				got = dialed{network: network, address: address, client: testutil.ClientAddr(ctx)}
				return nil, errors.New("refused")
			})})
			listen.ListenPacket(scenario.ctx, "udp4", ":0")
			if got != scenario.want {
				t.Fatalf("the listener saw %+v, want %+v", got, scenario.want)
			}
		})
	}
}

// wait bounds every wait of the tests.
const wait = 5 * time.Second

type dialed struct{ network, address, client string }

func TestListenProxiesThroughTheWay(t *testing.T) {
	setEnv(t, "", "")
	dialer := &controlDialer{refuse: errors.New("refused")}
	direct := &directListener{}
	listen := Listen(config.UDP{}, Options{Name: "proxied", Base: &net.Dialer{}, Direct: direct, Dialer: dialer, HasWay: true})
	client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 2), Port: 50000}
	conn := session(t, listen, client)
	if _, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}); !errors.Is(err, dialer.refuse) {
		t.Fatalf("write = %v, want the way's %v", err, dialer.refuse)
	}
	if want := []dialed{{network: "udp", address: "192.0.2.1:53", client: client.String()}}; !slices.Equal(dialer.recorded(), want) {
		t.Fatalf("the way dials %+v, want %+v", dialer.recorded(), want)
	}
	if direct.listens != 0 {
		t.Fatalf("%d direct sockets, want none", direct.listens)
	}
}

func TestListenNAT(t *testing.T) {
	for _, scenario := range []struct {
		name           string
		noWay          bool
		nat            string
		envNo, envOnly string
		shunted        bool
		symmetric      bool
	}{
		{name: "full cone", nat: config.UDPNATFullCone},
		{name: "full cone over a NO_PROXY list", nat: config.UDPNATFullCone, envNo: "192.0.2.1"},
		{name: "symmetric", nat: config.UDPNATSymmetric, symmetric: true},
		{name: "default"},
		// Shunted ways stay symmetric by default.
		{name: "NO_PROXY list", envNo: "192.0.2.1", symmetric: true},
		{name: "ONLY_PROXY list", envOnly: "192.0.2.1", symmetric: true},
		{name: "shunted", shunted: true, symmetric: true},
		{name: "full cone shunted", nat: config.UDPNATFullCone, shunted: true},
		{name: "no way with NO_PROXY list", noWay: true, envNo: "192.0.2.1"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			setEnv(t, scenario.envNo, scenario.envOnly)
			dialer, direct := &echoDialer{}, &directListener{}
			listen := Listen(config.UDP{NAT: scenario.nat}, Options{Name: "shunt", Base: &net.Dialer{}, Direct: direct, Dialer: dialer, HasWay: !scenario.noWay, Shunted: scenario.shunted})
			assertFullCone(t, session(t, listen, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 50000}))
			dials := dialer.dialed()
			if got := len(dials) == 2; got != scenario.symmetric {
				t.Fatalf("UDP symmetric = %v with dials %v, want %v", got, dials, scenario.symmetric)
			}
			if scenario.noWay != (direct.listens == 1 && len(dials) == 0) {
				t.Fatalf("%d direct sockets with dials %v, want one for what has no way alone", direct.listens, dials)
			}
		})
	}
}

// wayShapes are the shapes of a way and what the UDP that goes out by it does in proxy mode: through the way, or directly.
var wayShapes = []struct {
	name          string
	hasWay, forks bool
	proxy         string
}{
	{name: "hops", hasWay: true, proxy: config.UDPModeProxy},
	{name: "routes", hasWay: true, forks: true, proxy: config.UDPModeProxy},
	{name: "no way", proxy: config.UDPModeDirect},
}

func TestListenModes(t *testing.T) {
	for _, shape := range wayShapes {
		for _, settings := range []config.UDP{
			{},
			{Mode: config.UDPModeProxy},
			{NAT: config.UDPNATSymmetric},
			{NAT: config.UDPNATFullCone},
			{Mode: config.UDPModeDirect},
			{Mode: config.UDPModeDirect, NAT: config.UDPNATSymmetric},
			{Mode: config.UDPModeBlock, NAT: config.UDPNATSymmetric},
		} {
			t.Run(shape.name+" "+cmp.Or(settings.Mode, "absent")+" "+cmp.Or(settings.NAT, "default"), func(t *testing.T) {
				setEnv(t, "", "")
				base, dialer, direct := &controlDialer{}, &echoDialer{}, &directListener{}
				var accounted []string
				listen := Listen(settings, Options{
					Name: "proxy", Base: base, Direct: direct, Dialer: dialer, HasWay: shape.hasWay, Forks: shape.forks,
					Account: func(ctx context.Context, conn net.PacketConn) net.PacketConn {
						accounted = append(accounted, testutil.ClientAddr(ctx))
						return conn
					},
				})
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
						t.Fatalf("ListenPacket error = %v, want it refused as blocked", err)
					}
					if direct.listens != 0 || len(dialer.dialed()) != 0 || len(base.recorded()) != 0 || len(accounted) != 0 {
						t.Fatalf("%d direct sockets, way dials %v, base dials %v, %v accounted; want none", direct.listens, dialer.dialed(), base.recorded(), accounted)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				echoes := assertFullCone(t, conn)
				// Routes decide each destination, whatever udp.nat.
				symmetric := settings.NAT == config.UDPNATSymmetric || mode == config.UDPModeProxy && shape.forks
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
				if direct.listens != wantDirect || len(dialer.dialed()) != wantDials || !slices.Equal(dials, wantBase) {
					t.Fatalf("%d direct sockets, way dials %v and base dials %+v; want %d direct, %d way dials, base dials %+v", direct.listens, dialer.dialed(), dials, wantDirect, wantDials, wantBase)
				}
				// What goes by the way is accounted by its dialer, the rest as one session of its client.
				var want []string
				if mode == config.UDPModeDirect {
					want = []string{client.String()}
				}
				if !slices.Equal(accounted, want) {
					t.Fatalf("accounted the sessions of %q, want those of %q", accounted, want)
				}
			})
		}
	}
}

// setEnv sets the matchers bridge derives from NO_PROXY and ONLY_PROXY, none when empty, until the test ends.
func setEnv(t *testing.T, noProxy, onlyProxy string) {
	previousNoProxy, previousOnlyProxy := chain.NoProxy, chain.OnlyProxy
	t.Cleanup(func() { chain.NoProxy, chain.OnlyProxy = previousNoProxy, previousOnlyProxy })
	matcher := func(list string) hostmatcher.Matcher {
		if list == "" {
			return nil
		}
		return hostmatcher.NewMatcher([]string{list})
	}
	chain.NoProxy, chain.OnlyProxy = matcher(noProxy), matcher(onlyProxy)
}

// directListener opens sockets on which each datagram comes back, and counts them.
type directListener struct{ listens int }

func (l *directListener) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	l.listens++
	return newEchoConn(), nil
}

// session opens a UDP session's socket of listen for client, closed when the test ends.
func session(t *testing.T, listen netflow.PacketListener, client net.Addr) net.PacketConn {
	t.Helper()
	conn, err := listen.ListenPacket(netflow.WithClientAddr(context.Background(), client), "udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// controlDialer dials for real, or fails with refuse unless nil, and records each dial with the address of its
// client.
type controlDialer struct {
	refuse error
	mu     sync.Mutex
	dials  []dialed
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

// assertFullCone writes from conn to two echo servers, wants each echo back from its source, and returns them in order.
func assertFullCone(t *testing.T, conn net.PacketConn) []*net.UDPAddr {
	t.Helper()
	var targets []*net.UDPAddr
	want := map[string]string{}
	for _, payload := range []string{"first", "second"} {
		echo := testutil.UDPEcho(t)
		targets = append(targets, echo)
		want[echo.String()] = payload
		if _, err := conn.WriteTo([]byte(payload), echo); err != nil {
			t.Fatalf("write to %s: %v", echo, err)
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
	timeout := time.After(wait)
	for range len(want) {
		select {
		case echo := <-echoes:
			if echo.err != nil {
				t.Fatalf("read echoes %v: %v, want %v", got, echo.err, want)
			}
			addr, ok := echo.source.(*net.UDPAddr)
			if !ok {
				t.Fatalf("echo source %v is a %T, want a *net.UDPAddr", echo.source, echo.source)
			}
			got[addr.String()] = echo.payload
		case <-timeout:
			conn.Close()
			t.Fatalf("read echoes %v: none more within %v, want %v", got, wait, want)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("echoes by source %v, want %v", got, want)
	}
	return targets
}

// listenPacket is a UDP listen config opening each session's socket with its func.
type listenPacket func(ctx context.Context, network, address string) (net.PacketConn, error)

func (listen listenPacket) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return listen(ctx, network, address)
}

// echoConn is an in-memory UDP socket on which each datagram comes back from the address it was sent to.
type echoConn struct {
	net.PacketConn
	replies chan datagram
	closed  chan struct{}
	once    sync.Once
}

type datagram struct {
	payload []byte
	source  net.Addr
}

func newEchoConn() *echoConn {
	return &echoConn{replies: make(chan datagram, 8), closed: make(chan struct{})}
}

func (conn *echoConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn.replies <- datagram{payload: slices.Clone(p), source: addr}
	return len(p), nil
}

func (conn *echoConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case datagram := <-conn.replies:
		return copy(p, datagram.payload), datagram.source, nil
	case <-conn.closed:
		return 0, nil, net.ErrClosed
	}
}

func (conn *echoConn) Close() error {
	conn.once.Do(func() { close(conn.closed) })
	return nil
}

func (conn *echoConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

// echoDialer dials each address as a dialedEcho and records the addresses.
type echoDialer struct {
	mu        sync.Mutex
	addresses []string
}

func (dialer *echoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	remote, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	conn := dialedEcho{echoConn: newEchoConn(), remote: remote}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	dialer.addresses = append(dialer.addresses, address)
	return conn, nil
}

func (dialer *echoDialer) dialed() []string {
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	return slices.Clone(dialer.addresses)
}

// dialedEcho is a echoConn dialed to remote: it can address any destination, and Write and Read are with remote.
type dialedEcho struct {
	*echoConn
	remote net.Addr
}

func (conn dialedEcho) Write(p []byte) (int, error) { return conn.WriteTo(p, conn.remote) }

func (conn dialedEcho) Read(p []byte) (int, error) {
	n, _, err := conn.ReadFrom(p)
	return n, err
}

func (conn dialedEcho) RemoteAddr() net.Addr { return conn.remote }
