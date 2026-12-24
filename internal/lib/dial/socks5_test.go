package dial

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/netflow/datagram"
	"github.com/wzshiming/permuteproxy"
)

// exchange is a message a proxy of scriptedProxy waits for, in one packet, and what it answers.
type exchange struct{ want, answer string }

// scriptedProxy serves one connection by script and reports what went wrong, or nil, once it is through; then it echoes.
func scriptedProxy(t *testing.T, script ...exchange) (address string, result <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(udpTestWait))
		b := make([]byte, 1024)
		for _, step := range script {
			// A single read: the client writes each message at once.
			n, err := conn.Read(b)
			if err == nil && string(b[:n]) != step.want {
				err = fmt.Errorf("the client sent %q, want %q", b[:n], step.want)
			}
			if err != nil {
				done <- err
				return
			}
			io.WriteString(conn, step.answer)
		}
		done <- nil
		io.Copy(conn, conn)
	}()
	return listener.Addr().String(), done
}

func socks5Hop(t *testing.T, address string) permuteproxy.Network {
	t.Helper()
	hop, err := newHop(t.Context(), &net.Dialer{}, address)
	if err != nil {
		t.Fatal(err)
	}
	network, ok := hop.(socks5Network)
	if !ok {
		t.Fatalf("the hop is a %T, want a socks5Network", hop)
	}
	return network
}

const (
	socks5Greeting = "\x05\x01\x00"
	socks5Bound    = "\x05\x00\x00\x01\x7f\x00\x00\x01\x1f\x90"
)

func TestSOCKS5Dial(t *testing.T) {
	for _, scenario := range []struct {
		name, user, scheme, target string
		script                     []exchange
	}{
		{name: "IPv4", target: "192.0.2.1:443", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", socks5Bound}}},
		{name: "IPv6", target: "[2001:db8::1]:443", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x01\xbb", socks5Bound}}},
		{name: "name", scheme: "socks5h", target: "example.com:80", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x03\x0bexample.com\x00\x50", socks5Bound}}},
		{name: "password", user: "me:secret@", target: "192.0.2.1:443", script: []exchange{
			{"\x05\x02\x00\x02", "\x05\x02"}, {"\x01\x02me\x06secret", "\x01\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", socks5Bound}}},
		{name: "password not asked for", user: "me:secret@", target: "192.0.2.1:443", script: []exchange{
			{"\x05\x02\x00\x02", "\x05\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", socks5Bound}}},
		{name: "bound to a name", target: "192.0.2.1:443", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", "\x05\x00\x00\x03\x05proxy\x1f\x90"}}},
		{name: "bound to an empty name", target: "192.0.2.1:443", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", "\x05\x00\x00\x03\x00\x00\x00"}}},
		{name: "bound to IPv6", target: "192.0.2.1:443", script: []exchange{
			{socks5Greeting, "\x05\x00"}, {"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb", "\x05\x00\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1f\x90"}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			// The target speaks first, in the packet of the reply: the handshake leaves that to the reader.
			last := &scenario.script[len(scenario.script)-1]
			last.answer += "banner"
			address, result := scriptedProxy(t, scenario.script...)
			scheme := scenario.scheme
			if scheme == "" {
				scheme = "socks5"
			}
			conn, err := socks5Hop(t, scheme+"://"+scenario.user+address).DialContext(t.Context(), "tcp", scenario.target)
			if scripted := <-result; scripted != nil {
				t.Fatal(scripted)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(udpTestWait))
			got := make([]byte, len("bannerping"))
			if _, err := io.ReadFull(conn, got[:len("banner")]); err != nil {
				t.Fatal(err)
			}
			io.WriteString(conn, "ping")
			if _, err := io.ReadFull(conn, got[len("banner"):]); err != nil || string(got) != "bannerping" {
				t.Fatalf("read %q, %v", got, err)
			}
		})
	}
}

func TestSOCKS5DialFails(t *testing.T) {
	request := "\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb"
	for _, scenario := range []struct {
		name, user, want string
		script           []exchange
	}{
		{name: "refused", want: "connection refused", script: []exchange{{socks5Greeting, "\x05\x00"}, {request, "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00"}}},
		{name: "refused in short", want: "host unreachable", script: []exchange{{socks5Greeting, "\x05\x00"}, {request, "\x05\x04"}}},
		{name: "unknown code", want: "unknown code: 99", script: []exchange{{socks5Greeting, "\x05\x00"}, {request, "\x05\x63\x00\x01"}}},
		{name: "address type", want: "unrecognized address type 9", script: []exchange{{socks5Greeting, "\x05\x00"}, {request, "\x05\x00\x00\x09\x00"}}},
		{name: "another protocol", want: "unexpected protocol version 72", script: []exchange{{socks5Greeting, "HTTP/1.1 400"}}},
		{name: "no method", want: "no acceptable authentication methods", script: []exchange{{socks5Greeting, "\x05\xff"}}},
		{name: "needs a password", want: "need username/password", script: []exchange{{socks5Greeting, "\x05\x02"}}},
		{name: "wrong password", user: "me:secret@", want: "authentication failed 1", script: []exchange{{"\x05\x02\x00\x02", "\x05\x02"}, {"\x01\x02me\x06secret", "\x01\x01"}}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			address, result := scriptedProxy(t, scenario.script...)
			conn, err := socks5Hop(t, "socks5://"+scenario.user+address).DialContext(t.Context(), "tcp", "192.0.2.1:443")
			if scripted := <-result; scripted != nil {
				t.Fatal(scripted)
			}
			if err == nil {
				conn.Close()
				t.Fatal("the dial succeeded")
			}
			if !strings.Contains(err.Error(), scenario.want) {
				t.Fatalf("the dial fails with %q, want %q in it", err, scenario.want)
			}
		})
	}
}

// A proxy that never answers holds a dial no longer than its context.
func TestSOCKS5DialEndsWithContext(t *testing.T) {
	address, _ := scriptedProxy(t, exchange{socks5Greeting, ""}, exchange{"never", ""})
	for _, network := range []string{"tcp", "udp"} {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := socks5Hop(t, "socks5://"+address).DialContext(ctx, network, "192.0.2.1:443")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("the dial of %s fails with %v, want %v", network, err, context.DeadlineExceeded)
		}
		if took := time.Since(start); took > udpTestWait {
			t.Fatalf("the dial of %s took %s", network, took)
		}
	}
}

// noDeadlines is a conn that takes no deadlines, as one through an ssh hop.
type noDeadlines struct{ net.Conn }

func (noDeadlines) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (noDeadlines) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (noDeadlines) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }

type pipeDialer struct{ conn net.Conn }

func (d pipeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, nil
}

// Nor does a proxy behind a conn without deadlines, which is closed then.
func TestSOCKS5DialEndsWithContextWithoutDeadlines(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		near, far := net.Pipe()
		defer far.Close()
		drained := make(chan error, 1)
		go func() {
			_, err := io.Copy(io.Discard, far)
			drained <- err
		}()
		hop, err := newHop(t.Context(), pipeDialer{noDeadlines{near}}, "socks5://192.0.2.9:1080")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := hop.DialContext(ctx, network, "192.0.2.1:443"); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("the dial of %s fails with %v, want %v", network, err, context.DeadlineExceeded)
			}
		case <-time.After(udpTestWait):
			t.Fatalf("the dial of %s goes on", network)
		}
		select {
		case <-drained:
		case <-time.After(udpTestWait):
			t.Fatalf("the conn of the dial of %s stays open", network)
		}
	}
}

// largeEcho sends each datagram back, however large, until the test ends, and returns its address.
func largeEcho(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		b := make([]byte, maxDatagram)
		for {
			n, source, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			conn.WriteTo(b[:n], source)
		}
	}()
	return conn.LocalAddr().String()
}

func TestSOCKS5DatagramsRoundTrip(t *testing.T) {
	proxy := startSOCKS5Proxy(t)
	echo := largeEcho(t)
	conn, err := socks5Hop(t, "socks5://"+proxy).DialContext(t.Context(), "udp", echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(udpTestWait))
	if got := conn.RemoteAddr().String(); got != echo {
		t.Fatalf("the conn is to %s, want %s", got, echo)
	}
	wait := datagram.Waiter(conn)
	if wait == nil {
		t.Fatal("the conn does not tell when it has a datagram")
	}
	sizes := []int{0, 1, 1200, 9000}
	// macOS sends no datagram of more than 9216 bytes, unless net.inet.udp.maxdgram is raised.
	if runtime.GOOS != "darwin" {
		sizes = append(sizes, 60000)
	}
	for _, size := range sizes {
		sent := bytes.Repeat([]byte{byte(size)}, size)
		if n, err := conn.Write(sent); n != size || err != nil {
			t.Fatalf("wrote %d of %d bytes: %v", n, size, err)
		}
		if err := wait(); err != nil {
			t.Fatal(err)
		}
		// One buffer the datagram is read straight into, and one it is not.
		got := make([]byte, maxDatagram)
		if size%2 == 1 || size == 9000 {
			got = got[:10000]
		}
		n, err := conn.Read(got)
		if err != nil || !bytes.Equal(got[:n], sent) {
			t.Fatalf("read %d bytes, %v, want the %d sent", n, err, size)
		}
	}
	// What does not fit is cut off, as a socket does.
	conn.Write([]byte("datagram"))
	short := make([]byte, 4)
	if n, err := conn.Read(short); err != nil || string(short[:n]) != "data" {
		t.Fatalf("read %q, %v, want the start of the datagram", short[:n], err)
	}
}

// relaySide is an association whose proxy the test plays: control is its connection, relay the socket of the relay.
func relaySide(t testing.TB) (association *socks5Association, control net.Conn, relay net.PacketConn) {
	t.Helper()
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	association = &socks5Association{socket: socket, control: near, relay: relay.LocalAddr().(*net.UDPAddr).AddrPort()}
	go association.watch()
	t.Cleanup(func() { association.Close(); relay.Close(); far.Close() })
	association.SetDeadline(time.Now().Add(udpTestWait))
	relay.SetDeadline(time.Now().Add(udpTestWait))
	return association, far, relay
}

func TestSOCKS5AssociationPassesOverForeignDatagrams(t *testing.T) {
	association, _, relay := relaySide(t)
	stranger, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	local := association.LocalAddr()
	stranger.WriteTo([]byte("\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35stranger"), local)
	for _, datagram := range []string{
		"", "\x00\x00", "\x00\x00\x00", "\x00\x00\x00\x01\xc0\x00", "\x00\x00\x00\x03\xffshort", "\x00\x00\x00\x07\xc0\x00\x02\x01\x00\x35type",
		"\x00\x00\x01\x01\xc0\x00\x02\x01\x00\x35fragment",
		"\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35whole",
		"\x00\x00\x00\x03\x04name\x00\x35named",
	} {
		if _, err := relay.WriteTo([]byte(datagram), local); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 100)
	for _, want := range []struct{ payload, source string }{{"whole", "192.0.2.1:53"}, {"named", "name:53"}} {
		n, source, err := association.ReadFrom(b)
		if err != nil || string(b[:n]) != want.payload || source.String() != want.source {
			t.Fatalf("read %q from %v, %v, want %+v", b[:n], source, err, want)
		}
	}
}

func TestSOCKS5AssociationAddresses(t *testing.T) {
	association, _, relay := relaySide(t)
	b := make([]byte, 100)
	for _, scenario := range []struct {
		addr net.Addr
		want string
	}{
		{&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}, "\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35x"},
		{&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}, "\x00\x00\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x35x"},
		{socks5PeerName("example.com:53"), "\x00\x00\x00\x03\x0bexample.com\x00\x35x"},
		{socks5PeerName("192.0.2.1:53"), "\x00\x00\x00\x01\xc0\x00\x02\x01\x00\x35x"},
	} {
		if n, err := association.WriteTo([]byte("x"), scenario.addr); n != 1 || err != nil {
			t.Fatalf("wrote %d bytes to %s: %v", n, scenario.addr, err)
		}
		n, _, err := relay.ReadFrom(b)
		if err != nil || string(b[:n]) != scenario.want {
			t.Fatalf("the relay read %q, %v, want %q", b[:n], err, scenario.want)
		}
	}
	for _, addr := range []net.Addr{nil, socks5PeerName("no port"), socks5PeerName("example.com:http"), socks5PeerName(strings.Repeat("x", 256) + ":53")} {
		if _, err := association.WriteTo([]byte("x"), addr); err == nil {
			t.Fatalf("wrote to %v", addr)
		}
	}
}

// The association ends with its connection to the proxy, whichever side closes that.
func TestSOCKS5AssociationEndsWithControl(t *testing.T) {
	association, control, _ := relaySide(t)
	control.Close()
	if _, _, err := association.ReadFrom(make([]byte, 100)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a read fails with %v once the proxy is gone, want %v", err, net.ErrClosed)
	}
	association, control, _ = relaySide(t)
	association.Close()
	control.SetDeadline(time.Now().Add(udpTestWait))
	if _, err := control.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the proxy reads %v once the association is closed, want EOF", err)
	}
}

// BenchmarkSOCKS5Datagram sends a datagram through an association to its relay and back, which allocates nothing.
func BenchmarkSOCKS5Datagram(b *testing.B) {
	association, _, relay := relaySide(b)
	target := netip.MustParseAddrPort("192.0.2.1:53")
	payload, buffer := make([]byte, 1200), make([]byte, maxDatagram)
	back := association.LocalAddr().(*net.UDPAddr).AddrPort()
	far := relay.(*net.UDPConn)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		association.SetDeadline(time.Now().Add(udpTestWait))
		far.SetDeadline(time.Now().Add(udpTestWait))
		if _, err := association.WriteToAddrPort(payload, target); err != nil {
			b.Fatal(err)
		}
		n, _, err := far.ReadFromUDPAddrPort(buffer)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := far.WriteToUDPAddrPort(buffer[:n], back); err != nil {
			b.Fatal(err)
		}
		if n, _, err := association.ReadFromAddrPort(buffer); n != len(payload) || err != nil {
			b.Fatal(n, err)
		}
	}
}
