package ways

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/sniff"
)

// TestRouteRequests checks what the routes know of a dial, from its address and from what sniffing left in its ctx,
// and of a captured flow before it is sniffed.
func TestRouteRequests(test *testing.T) {
	client := &net.TCPAddr{IP: net.IPv4(192, 168, 1, 7), Port: 50000}
	ctx := netflow.WithClientAddr(context.Background(), client)
	if got := dialRequest(ctx, "tcp", "Example.com:443"); got.Domain != "example.com" || got.Addr.IsValid() || got.Port != 443 ||
		got.Source != netip.MustParseAddrPort("192.168.1.7:50000") || got.Protocol != "" || !got.Sniffed {
		test.Fatalf("request of a dial to a domain = %+v", got)
	}
	sniffed := netflow.WithDomain(ctx, "sni.example")
	if got := dialRequest(sniffed, "tcp4", "192.0.2.1:443"); got.Domain != "sni.example" || got.Addr != netip.MustParseAddr("192.0.2.1") || got.Network != "tcp" {
		test.Fatalf("request of a dial to an address whose domain was sniffed = %+v", got)
	}
	// The domain a client named is the one it is routed by, whatever was sniffed.
	if got := dialRequest(sniffed, "tcp", "named.example:443"); got.Domain != "named.example" {
		test.Fatalf("request of a dial to a domain = %+v, want its own domain", got)
	}

	pool, err := fakeip.New([]netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, nil)
	if err != nil {
		test.Fatal(err)
	}
	flow := func(target string) netflow.Flow {
		a, _ := net.Pipe()
		return flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), netip.MustParseAddrPort("192.168.1.7:50000"), a)
	}
	if got := flowRequest(context.Background(), flow("192.0.2.1:443"), pool); got.Addr != netip.MustParseAddr("192.0.2.1") || got.Port != 443 ||
		got.Network != "tcp" || got.Source != netip.MustParseAddrPort("192.168.1.7:50000") || got.Sniffed {
		test.Fatalf("request of a flow = %+v", got)
	}
	// A flow to a fake address is known by its domain, as its dial is.
	fake := netflow.WithDomain(context.Background(), "fake.example")
	if got := flowRequest(fake, flow("198.19.0.9:443"), pool); got.Addr.IsValid() || got.Domain != "fake.example" {
		test.Fatalf("request of a flow to a fake address = %+v, want its domain alone", got)
	}
}

// TestSniffsFlow checks that a capture sniffs exactly the flows the routes of its way need to know more of.
func TestSniffsFlow(test *testing.T) {
	env := testEnv(test)
	flow := func(network, target string) netflow.Flow {
		a, _ := net.Pipe()
		return flowtest.NewFlow(network, netip.MustParseAddrPort(target), netip.MustParseAddrPort("192.168.1.7:50000"), a)
	}
	sniffs := SniffsFlow(routeWay().Routes, env, noPool)
	if sniffs == nil {
		test.Fatal("no flow of a way whose routes match by domain and protocol is sniffed")
	}
	for _, scenario := range []struct {
		name string
		ctx  context.Context
		flow netflow.Flow
		want bool
	}{
		{"an address may have a domain of a route", context.Background(), flow("tcp", "192.0.2.1:443"), true},
		{"so may one of udp", context.Background(), flow("udp", "192.0.2.1:443"), true},
		{"a domain known has no protocol yet", netflow.WithDomain(context.Background(), "example.com"), flow("tcp", "192.0.2.1:443"), true},
		{"a domain known decides", netflow.WithDomain(context.Background(), "x.ads.example"), flow("tcp", "192.0.2.1:443"), false},
	} {
		if got := sniffs(scenario.ctx, scenario.flow); got != scenario.want {
			test.Errorf("%s: sniffed = %v, want %v", scenario.name, got, scenario.want)
		}
	}
	// A flow the capture rules sniffed already is not read again.
	if sniffs(sniffedContext(test, "example.com"), flow("tcp", "192.0.2.1:443")) {
		test.Error("a flow that was sniffed is sniffed again")
	}
	// Routes by addresses and ports alone need none, and neither does a way without routes.
	plain := []config.Route{
		{Match: routeMatch("ip", "10.0.0.0/8"), Routes: []config.Route{{Match: routeMatch("port", "22"), Action: config.ActionReject}}},
	}
	if SniffsFlow(plain, env, noPool) != nil || SniffsFlow(nil, env, noPool) != nil {
		test.Fatal("the flows of a way whose routes tell nothing by sniffing are sniffed")
	}
	// A route after another is asked only of the flows that come that far.
	plain[0].Routes[0].Match = routeMatch("protocol", "tls")
	plain = append(plain, config.Route{Match: routeMatch("port", "53"), Action: config.ActionDirect})
	sniffs = SniffsFlow(plain, env, noPool)
	if sniffs == nil {
		test.Fatal("no flow of a way is sniffed for a route after another to match it by protocol")
	}
	for target, want := range map[string]bool{"10.1.1.1:443": true, "192.0.2.1:53": false, "192.0.2.1:443": false} {
		if got := sniffs(context.Background(), flow("tcp", target)); got != want {
			test.Errorf("a flow to %s: sniffed = %v, want %v", target, got, want)
		}
	}
}

// TestRoutesByAWaySniff checks that what the routes of a way that a route names match by is sniffed for.
func TestRoutesByAWaySniff(test *testing.T) {
	ways := namedWays()
	// By the port alone, the routes ask sniffing nothing but those of office.
	ways = append(ways, config.Way{Name: "port", Routes: []config.Route{{Match: routeMatch("port", "80"), ForwardWay: "office"}}})
	env := testEnv(test)
	routes := value.Get(resolvedWays(test, ways), "port").Routes
	sniffs := SniffsFlow(routes, env, noPool)
	if sniffs == nil {
		test.Fatal("no flow sent on by a way whose routes match by protocol is sniffed")
	}
	flow := func(target string) netflow.Flow {
		a, _ := net.Pipe()
		return flowtest.NewFlow("tcp", netip.MustParseAddrPort(target), netip.MustParseAddrPort("192.168.1.7:50000"), a)
	}
	for target, want := range map[string]bool{"192.0.2.1:80": true, "192.0.2.1:443": false} {
		if got := sniffs(context.Background(), flow(target)); got != want {
			test.Errorf("a flow to %s: sniffed = %v, want %v", target, got, want)
		}
	}
	if needs := SniffsDial(routes, env, noPool); needs == nil || !needs(context.Background(), "tcp", "192.0.2.1:80") || needs(context.Background(), "tcp", "192.0.2.1:443") {
		test.Error("the dials of a listener sent on by a way whose routes match by protocol are not sniffed alone")
	}
}

// sniffSeen is a dial the dialer behind a sniffDialer was asked for, with what sniffing told of it.
type sniffSeen struct {
	network, address, protocol, domain string
}

// sniffTarget is a dialer that records its dials and answers each with one end of a pipe, whose other end it hands to
// serve.
type sniffTarget struct {
	refuse error
	serve  func(net.Conn)

	mu    sync.Mutex
	dials []sniffSeen
	dialt chan struct{}
}

func newSniffTarget(serve func(net.Conn)) *sniffTarget {
	return &sniffTarget{serve: serve, dialt: make(chan struct{}, 8)}
}

func (t *sniffTarget) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	t.mu.Lock()
	t.dials = append(t.dials, sniffSeen{network, address, string(sniff.ProtocolOf(ctx)), netflow.Domain(ctx)})
	t.mu.Unlock()
	t.dialt <- struct{}{}
	if t.refuse != nil {
		return nil, t.refuse
	}
	ours, theirs := net.Pipe()
	go t.serve(theirs)
	return ours, nil
}

func (t *sniffTarget) seen(test *testing.T) sniffSeen {
	test.Helper()
	select {
	case <-t.dialt:
	case <-time.After(5 * time.Second):
		test.Fatal("the dialer behind was never asked")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dials[len(t.dials)-1]
}

func sniffRoutes(kinds map[string][]string) []config.Route {
	return []config.Route{{Match: config.Match{Kinds: kinds}, Action: config.ActionReject}}
}

// TestSniffDialerTellsTheProtocolAndDomainOfAListenedConnection checks that a dial of a proxy listener whose routes
// match by protocol returns at once, and is dialled once what the client writes tells its protocol and the domain it
// asks for, with all it wrote passed on.
func TestSniffDialerTellsTheProtocolAndDomainOfAListenedConnection(test *testing.T) {
	got := make(chan []byte, 1)
	target := newSniffTarget(func(conn net.Conn) {
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		got <- []byte(line)
		io.WriteString(conn, "HTTP/1.1 204 No Content\r\n\r\n")
	})
	dialer := Sniffing(target, SniffsDial(sniffRoutes(map[string][]string{"protocol": {"tls"}}), testEnv(test), noPool))

	conn, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:80")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	select {
	case <-target.dialt:
		test.Fatal("dialled before the client wrote anything")
	default:
	}
	request := "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		test.Fatal(err)
	}
	seen := target.seen(test)
	if seen != (sniffSeen{"tcp", "192.0.2.1:80", "http", "www.example.com"}) {
		test.Fatalf("dialled %+v, want the address with protocol http and the Host", seen)
	}
	if line := string(<-got); line != "GET / HTTP/1.1\r\n" {
		test.Fatalf("the target read %q, want what the client wrote first", line)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || reply != "HTTP/1.1 204 No Content\r\n" {
		test.Fatalf("read %q, %v, want the reply of the target", reply, err)
	}
}

// TestSniffDialerTellsTLS checks the server name of a TLS ClientHello sent through a sniffed dial.
func TestSniffDialerTellsTLS(test *testing.T) {
	target := newSniffTarget(func(conn net.Conn) { io.Copy(io.Discard, conn) })
	dialer := Sniffing(target, SniffsDial(sniffRoutes(map[string][]string{"domain": {"blocked.example"}}), testEnv(test), noPool))
	conn, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	go tls.Client(conn, &tls.Config{ServerName: "www.example.org"}).Handshake()
	if seen := target.seen(test); seen.protocol != "tls" || seen.domain != "www.example.org" {
		test.Fatalf("dialled %+v, want protocol tls and the server name", seen)
	}
}

// TestSniffDialerWaitsNoLongerThanTheClient checks that a client that waits for its server to speak first is dialled
// after the sniffer gives up, as of no protocol it tells, and reads what the server sends.
func TestSniffDialerWaitsNoLongerThanTheClient(test *testing.T) {
	target := newSniffTarget(func(conn net.Conn) {
		defer conn.Close()
		io.WriteString(conn, "SSH-2.0-server\r\n")
		io.Copy(io.Discard, conn)
	})
	dialer := Sniffing(target, SniffsDial(sniffRoutes(map[string][]string{"protocol": {"http"}}), testEnv(test), noPool))
	conn, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:22")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	banner, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || banner != "SSH-2.0-server\r\n" {
		test.Fatalf("read %q, %v, want the banner of the server", banner, err)
	}
	if seen := target.seen(test); seen.protocol != "unknown" {
		test.Fatalf("dialled %+v, want protocol unknown", seen)
	}
}

// TestSniffDialerEndsAConnectionItCannotDial checks that a sniffed connection whose dial fails, as one the routes
// reject does, reads the error.
func TestSniffDialerEndsAConnectionItCannotDial(test *testing.T) {
	target := newSniffTarget(nil)
	target.refuse = errors.New("rejected by route")
	dialer := Sniffing(target, SniffsDial(sniffRoutes(map[string][]string{"protocol": {"http"}}), testEnv(test), noPool))
	conn, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:80")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || err.Error() != "rejected by route" {
		test.Fatalf("read %v, want the error of the dial", err)
	}
}

// TestSniffDialerDialsAtOnceWhatTheRoutesTellWithoutSniffing checks that only the dials the first route that may
// match needs sniffing for wait for it: routes that tell by the port, or that match no protocol, dial at once.
func TestSniffDialerDialsAtOnceWhatTheRoutesTellWithoutSniffing(test *testing.T) {
	target := newSniffTarget(func(conn net.Conn) { conn.Close() })
	if needs := SniffsDial(sniffRoutes(map[string][]string{"port": {"22"}}), testEnv(test), noPool); needs != nil {
		test.Fatal("routes that never sniff tell dials to be sniffed")
	}
	routes := []config.Route{
		{Match: config.Match{Kinds: map[string][]string{"port": {"22"}}}, Action: config.ActionDirect},
		{Match: config.Match{Kinds: map[string][]string{"protocol": {"tls"}}}, Action: config.ActionReject},
	}
	dialer := Sniffing(target, SniffsDial(routes, testEnv(test), noPool))
	conn, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:22")
	if err != nil {
		test.Fatal(err)
	}
	conn.Close()
	if seen := target.seen(test); seen.protocol != "" {
		test.Fatalf("dialled %+v, want it dialled as it was, the first route telling it by its port", seen)
	}
	// A dial that is sniffed already passes as it is.
	ctx := netflow.WithDomain(context.Background(), "x.example")
	if conn, err := dialer.DialContext(tlsSniffedContext(test, ctx), "tcp", "192.0.2.1:443"); err != nil {
		test.Fatal(err)
	} else {
		conn.Close()
	}
	if seen := target.seen(test); seen.protocol != "tls" {
		test.Fatalf("dialled %+v, want the dial of a sniffed flow passed on at once", seen)
	}
}

// tlsSniffedContext is ctx as a sniff.Handler hands on a TLS flow.
func tlsSniffedContext(test *testing.T, ctx context.Context) context.Context {
	test.Helper()
	client, server := net.Pipe()
	defer client.Close()
	go tls.Client(client, &tls.Config{ServerName: "x.example"}).Handshake()
	found := make(chan context.Context, 1)
	flow := streamFlow{&sniffFlow{network: "tcp", conn: pipeConn{server}}}
	(&sniff.Handler{Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) { found <- ctx })}).ServeFlow(ctx, flow)
	return <-found
}

// TestSniffDialerSniffsTheDatagramsOfADestination checks a UDP destination of a SOCKS5 association: its datagrams
// are held until they tell their protocol, none for these, then go to the conn dialled, and its replies come back.
func TestSniffDialerSniffsTheDatagramsOfADestination(test *testing.T) {
	target := newSniffTarget(func(conn net.Conn) {
		defer conn.Close()
		buf := make([]byte, 64)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			conn.Write(append([]byte("echo "), buf[:n]...))
		}
	})
	dialer := Sniffing(target, SniffsDial(sniffRoutes(map[string][]string{"protocol": {"quic"}}), testEnv(test), noPool))
	conn, err := dialer.DialContext(context.Background(), "udp", "192.0.2.1:443")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(net.PacketConn); ok {
		test.Fatal("the conn of a destination is a PacketConn, which a UDP relay would take for a full cone")
	}
	conn.Write([]byte("one"))
	if seen := target.seen(test); seen.protocol != "unknown" || seen.network != "udp" {
		test.Fatalf("dialled %+v, want udp of protocol unknown", seen)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "echo one" {
		test.Fatalf("read %q, %v, want the reply to the datagram held", buf[:n], err)
	}
	conn.Write([]byte("two"))
	n, err = conn.Read(buf)
	if err != nil || string(buf[:n]) != "echo two" {
		test.Fatalf("read %q, %v, want the reply to the next datagram", buf[:n], err)
	}
}

// pipeConn is the end of a pipe a sniffer reads, a TCP conn that cannot half-close and resets by closing.
type pipeConn struct{ net.Conn }

func (pipeConn) CloseWrite() error { return errors.ErrUnsupported }
func (c pipeConn) Reset() error    { return c.Close() }

// gatedTarget is a dialer that dials a TCP listener on the loopback once its gate opens, and hands the conns the
// listener accepts to accepted.
type gatedTarget struct {
	gate     chan struct{}
	accepted chan net.Conn
	address  string
	// empty counts the empty writes to the conns it dialled.
	empty atomic.Int32
}

// gatedConn is a conn target dialled.
type gatedConn struct {
	*net.TCPConn
	target *gatedTarget
}

func (c gatedConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		c.target.empty.Add(1)
	}
	return c.TCPConn.Write(b)
}

func newGatedTarget(test *testing.T) *gatedTarget {
	test.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { l.Close() })
	t := &gatedTarget{gate: make(chan struct{}), accepted: make(chan net.Conn, 4), address: l.Addr().String()}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			test.Cleanup(func() { conn.Close() })
			t.accepted <- conn
		}
	}()
	return t
}

func (t *gatedTarget) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	<-t.gate
	conn, err := net.Dial(network, t.address)
	if err != nil {
		return nil, err
	}
	return gatedConn{conn.(*net.TCPConn), t}, nil
}

// accept returns the conn the listener accepted for the dial.
func (t *gatedTarget) accept(test *testing.T) net.Conn {
	test.Helper()
	select {
	case conn := <-t.accepted:
		return conn
	case <-time.After(5 * time.Second):
		test.Fatal("never dialled")
		return nil
	}
}

// dial dials through a sniffDialer of t that sniffs every dial, and writes the HTTP request that tells the protocol.
func (t *gatedTarget) dial(test *testing.T) net.Conn {
	test.Helper()
	d := sniffDialer{Dialer: t, needs: func(context.Context, string, string) bool { return true }}
	conn, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:80")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, sniffRequest); err != nil {
		test.Fatal(err)
	}
	return conn
}

// sniffRequest is what the clients of the tests of a sniffed stream write first.
const sniffRequest = "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"

// readAll reads conn to its end, failing the test past a while.
func readAll(test *testing.T, conn net.Conn) []byte {
	test.Helper()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(conn)
	if err != nil {
		test.Fatalf("read %d bytes then %v", len(b), err)
	}
	return b
}

// TestSniffedStreamKeepsTheOrderAcrossTheSwitch checks that what a client writes while it is held, more than the
// buffer takes, and on while the relay empties it and the stream switches to the conn dialled, reaches the target as
// it was written.
func TestSniffedStreamKeepsTheOrderAcrossTheSwitch(test *testing.T) {
	target := newGatedTarget(test)
	conn := target.dial(test)
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	written := make(chan error, 1)
	go func() {
		rest := payload
		for size := 1; len(rest) > 0; size = size*7%9001 + 1 {
			size := min(size, len(rest))
			if _, err := conn.Write(rest[:size]); err != nil {
				written <- err
				return
			}
			rest = rest[size:]
		}
		written <- conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	time.Sleep(20 * time.Millisecond)
	close(target.gate)
	got := readAll(test, target.accept(test))
	if err := <-written; err != nil {
		test.Fatal(err)
	}
	if want := append([]byte(sniffRequest), payload...); !bytes.Equal(got, want) {
		test.Fatalf("the target read %d bytes, want the %d written in their order", len(got), len(want))
	}
}

// TestSniffedStreamCopies checks io.Copy to and from a sniffed stream, which takes the conn dialled once there is one: what
// it copied before the switch comes first, and either end is passed on.
func TestSniffedStreamCopies(test *testing.T) {
	target := newGatedTarget(test)
	conn := target.dial(test)
	payload := bytes.Repeat([]byte("0123456789abcdef!"), 100_000)
	client, clientSide := net.Pipe()
	up := make(chan error, 1)
	go func() {
		n, err := io.Copy(conn, clientSide)
		if err == nil && n != int64(len(payload)) {
			err = fmt.Errorf("copied %d bytes, want %d", n, len(payload))
		}
		if err == nil {
			err = conn.(interface{ CloseWrite() error }).CloseWrite()
		}
		up <- err
	}()
	var received bytes.Buffer
	down := make(chan error, 1)
	go func() {
		_, err := io.Copy(&received, conn)
		down <- err
	}()
	go func() {
		client.Write(payload)
		client.Close()
	}()
	time.Sleep(20 * time.Millisecond)
	close(target.gate)
	remote := target.accept(test)
	got := readAll(test, remote)
	if err := <-up; err != nil {
		test.Fatal(err)
	}
	if want := append([]byte(sniffRequest), payload...); !bytes.Equal(got, want) {
		test.Fatalf("the target read %d bytes, want the %d copied in their order", len(got), len(want))
	}
	remote.Write(payload)
	remote.Close()
	if err := <-down; err != nil || !bytes.Equal(received.Bytes(), payload) {
		test.Fatalf("the client read %d bytes, %v, want %d", received.Len(), err, len(payload))
	}
}

// TestSniffedStreamCopiesEndWithTheDial checks that copies of a stream whose dial fails end with its error.
func TestSniffedStreamCopiesEndWithTheDial(test *testing.T) {
	failure := errors.New("refused")
	d := sniffDialer{Dialer: failingDialer{failure}, needs: func(context.Context, string, string) bool { return true }}
	conn, err := d.DialContext(context.Background(), "tcp", "192.0.2.1:80")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, sniffRequest)
	if _, err := io.Copy(io.Discard, conn); !errors.Is(err, failure) {
		test.Fatalf("the copy from the stream ends with %v, want %v", err, failure)
	}
	if _, err := io.Copy(conn, bytes.NewReader([]byte("more"))); !errors.Is(err, failure) {
		test.Fatalf("the copy to the stream ends with %v, want %v", err, failure)
	}
}

type failingDialer struct{ err error }

func (d failingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, d.err
}

// TestSniffedStreamKeepsTheWritesOfConcurrentWritersWhole checks writers that write at once across the switch: each
// write reaches the target whole, and those of a writer in their order.
func TestSniffedStreamKeepsTheWritesOfConcurrentWritersWhole(test *testing.T) {
	const writers, records, size = 4, 2000, 64
	target := newGatedTarget(test)
	conn := target.dial(test)
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			record := make([]byte, size)
			for i := range records {
				copy(record, fmt.Sprintf("%d %08d", w, i))
				record[size-1] = '\n'
				if _, err := conn.Write(record); err != nil {
					test.Error(err)
					return
				}
			}
		}()
	}
	time.Sleep(10 * time.Millisecond)
	close(target.gate)
	remote := target.accept(test)
	// Read while they write: what they write is more than the buffers of a socket of some systems hold, as Windows'.
	read := make(chan []byte, 1)
	go func() {
		remote.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(remote)
		read <- b
	}()
	wg.Wait()
	conn.(interface{ CloseWrite() error }).CloseWrite()
	got := <-read
	if !bytes.HasPrefix(got, []byte(sniffRequest)) {
		test.Fatalf("the target read %q first, want the request", got[:min(len(got), len(sniffRequest))])
	}
	got = got[len(sniffRequest):]
	if len(got) != writers*records*size {
		test.Fatalf("the target read %d bytes of records, want %d", len(got), writers*records*size)
	}
	next := make([]int, writers)
	for len(got) > 0 {
		var w, i int
		if _, err := fmt.Sscanf(string(got[:size]), "%d %d", &w, &i); err != nil || got[size-1] != '\n' || w >= writers {
			test.Fatalf("the target read a torn record %q", got[:size])
		}
		if i != next[w] {
			test.Fatalf("writer %d wrote record %d after %d", w, i, next[w]-1)
		}
		next[w]++
		got = got[size:]
	}
}

// TestSniffedStreamPassesTheEndOfWhatTheClientWrites checks the half-close of a client, before the dial and after the
// stream switched: the target reads all the client wrote, then its end, and its answer still reaches the client.
func TestSniffedStreamPassesTheEndOfWhatTheClientWrites(test *testing.T) {
	for _, before := range []bool{true, false} {
		test.Run(map[bool]string{true: "before the dial", false: "after the switch"}[before], func(test *testing.T) {
			target := newGatedTarget(test)
			conn := target.dial(test)
			if !before {
				close(target.gate)
				target.waitSwitched(test, conn)
			}
			io.WriteString(conn, "more")
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				test.Fatal(err)
			}
			if before {
				close(target.gate)
			}
			remote := target.accept(test)
			if got := string(readAll(test, remote)); got != sniffRequest+"more" {
				test.Fatalf("the target read %q, want all the client wrote", got)
			}
			io.WriteString(remote, "answer")
			remote.Close()
			if got := string(readAll(test, conn)); got != "answer" {
				test.Fatalf("the client read %q, want the answer of the target", got)
			}
		})
	}
}

// waitSwitched waits for the stream of conn, a sniffed one, to switch to the conn dialled: that sees an empty write to conn
// only from then on, as the relay writes none.
func (t *gatedTarget) waitSwitched(test *testing.T, conn net.Conn) {
	test.Helper()
	for range 500 {
		if _, err := conn.Write(nil); err != nil {
			test.Fatal(err)
		}
		if t.empty.Load() != 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	test.Fatal("the stream never switched")
}

// TestSniffedStreamClosedWhileSniffed checks a conn closed while its writes are held: a write waiting for room
// fails, and the conn dialled after is closed.
func TestSniffedStreamClosedWhileSniffed(test *testing.T) {
	target := newGatedTarget(test)
	conn := target.dial(test)
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(make([]byte, 4*relayBufferSize))
		written <- err
	}()
	time.Sleep(20 * time.Millisecond)
	conn.Close()
	select {
	case err := <-written:
		if err == nil {
			test.Fatal("a write held when the conn closed succeeded")
		}
	case <-time.After(5 * time.Second):
		test.Fatal("a write held when the conn closed never returned")
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		test.Fatal("a write after the conn closed succeeded")
	}
	close(target.gate)
	remote := target.accept(test)
	remote.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := remote.Read(make([]byte, 1)); err != io.EOF {
		test.Fatalf("the conn dialled read %d, %v, want it closed", n, err)
	}
}

// TestSniffedStreamWriteDeadline checks that a write that waits for room while the dial is held fails once its
// deadline passes, and that what it wrote before still reaches the target.
func TestSniffedStreamWriteDeadline(test *testing.T) {
	target := newGatedTarget(test)
	conn := target.dial(test)
	payload := make([]byte, 4*relayBufferSize)
	for i := range payload {
		payload[i] = byte(i % 253)
	}
	conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
	n, err := conn.Write(payload)
	if !errors.Is(err, os.ErrDeadlineExceeded) || n >= len(payload) {
		test.Fatalf("write = %d, %v, want part of it and the deadline exceeded", n, err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		test.Fatalf("write past the deadline = %v, want it exceeded", err)
	}
	conn.SetWriteDeadline(time.Time{})
	close(target.gate)
	remote := target.accept(test)
	conn.(interface{ CloseWrite() error }).CloseWrite()
	if got := readAll(test, remote); !bytes.Equal(got, append([]byte(sniffRequest), payload[:n]...)) {
		test.Fatalf("the target read %d bytes, want the request and the %d bytes written", len(got), n)
	}
}

// TestStreamBufferRelaysThroughReads checks the relay of a stream through a conn that reads it, as one without
// WriteTo does: what was held reaches the conn dialled, the stream switches, and what the client writes then goes
// straight to it.
func TestStreamBufferRelaysThroughReads(test *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	defer l.Close()
	remote, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		test.Fatal(err)
	}
	defer remote.Close()
	target, err := l.Accept()
	if err != nil {
		test.Fatal(err)
	}
	defer target.Close()
	s := newStreamBuffer(&net.TCPAddr{}, nil, newDeadline())
	if _, err := s.push([]byte("held ")); err != nil {
		test.Fatal(err)
	}
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		s.relay(struct{ net.Conn }{s}, remote)
	}()
	<-relayed
	if !s.switched {
		test.Fatal("the relay ended without switching the stream")
	}
	if _, err := s.push([]byte("straight")); err != nil {
		test.Fatal(err)
	}
	if err := s.end(); err != nil {
		test.Fatal(err)
	}
	if got := string(readAll(test, target)); got != "held straight" {
		test.Fatalf("the target read %q, want what was held, then what was written after the switch", got)
	}
}

// orderConn records what is written to it, in the order the writes end; a write of the rest of a write the switch of
// a streamBuffer found partly held takes a while, so that a write that overtook it would end first.
type orderConn struct {
	net.Conn
	mu      sync.Mutex
	written []byte
}

func (c *orderConn) Write(b []byte) (int, error) {
	if len(b) == 10 && b[0] == 'A' {
		time.Sleep(50 * time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written = append(c.written, b...)
	return len(b), nil
}

func (c *orderConn) Close() error { return nil }

// TestStreamBufferKeepsAWriteWholeAcrossTheSwitch checks that a write that comes once the stream switched waits for the
// rest of a write the switch found partly held, rather than reaching the conn dialled between its two parts.
func TestStreamBufferKeepsAWriteWholeAcrossTheSwitch(test *testing.T) {
	s := newStreamBuffer(&net.TCPAddr{}, nil, newDeadline())
	if _, err := s.push(bytes.Repeat([]byte{'x'}, relayBufferSize-10)); err != nil {
		test.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		// 10 bytes are held, and the write waits for room for the other 10.
		_, err := s.push(bytes.Repeat([]byte{'A'}, 20))
		first <- err
	}()
	switched := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.switched
	}
	second := make(chan error, 1)
	go func() {
		for !switched() {
			time.Sleep(time.Millisecond)
		}
		_, err := s.push([]byte("B"))
		second <- err
	}()
	time.Sleep(20 * time.Millisecond)
	remote := &orderConn{}
	s.relay(struct{ net.Conn }{s}, remote)
	if err := <-first; err != nil {
		test.Fatal(err)
	}
	if err := <-second; err != nil {
		test.Fatal(err)
	}
	remote.mu.Lock()
	defer remote.mu.Unlock()
	want := string(bytes.Repeat([]byte{'x'}, relayBufferSize-10)) + strings.Repeat("A", 20) + "B"
	if got := string(remote.written); got != want {
		test.Fatalf("the conn dialled got %q... ending %q, want every A before the B", got[:16], got[max(0, len(got)-24):])
	}
}
