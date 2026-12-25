package udp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow/addrport"
	flowdatagram "github.com/wzshiming/netflow/datagram"

	udpflow "github.com/wzshiming/netflow/handler/udp"
)

// openSocket is a socket that reaches any destination, as the UDP conns of a proxy do: not a *net.UDPConn, which is
// taken for a connected one.
type openSocket struct{ *net.UDPConn }

type openDialer struct{}

func (openDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	return openSocket{conn}, err
}

func proxiedSession(t *testing.T, dialer bridge.Dialer) *coneConn {
	t.Helper()
	conn := session(t, proxied(dialer, udpflow.ProxiedOptions{}), &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000})
	return conn.(*coneConn)
}

// waiting starts a WaitRead of conn, which must not end yet.
func waiting(t *testing.T, conn *coneConn) <-chan error {
	t.Helper()
	waited := make(chan error, 1)
	go func() { waited <- conn.WaitRead() }()
	select {
	case err := <-waited:
		t.Fatalf("the wait ends with %v at once", err)
	case <-time.After(20 * time.Millisecond):
	}
	return waited
}

func ended(t *testing.T, waited <-chan error) error {
	t.Helper()
	select {
	case err := <-waited:
		return err
	case <-time.After(wait):
		t.Fatal("the wait goes on")
		return nil
	}
}

func TestProxiedConeWaitsAndPassesAddrPorts(t *testing.T) {
	conn := proxiedSession(t, openDialer{})
	waited := waiting(t, conn)
	buf := make([]byte, 64)
	// Two destinations, over the one conn that is dialled for the first.
	for range 2 {
		echo := addrport.Unmap(testutil.UDPEcho(t).AddrPort())
		if _, err := conn.WriteToAddrPort([]byte("x"), echo); err != nil {
			t.Fatal(err)
		}
		if err := ended(t, waited); errors.Is(err, errors.ErrUnsupported) {
			t.Skip("a socket does not tell when it has a datagram on this system")
		} else if err != nil {
			t.Fatal(err)
		}
		n, source, err := conn.ReadFromAddrPort(buf)
		if err != nil || string(buf[:n]) != "x" || addrport.Unmap(source) != echo {
			t.Fatalf("read %q from %v, %v, want x from %v", buf[:n], source, err, echo)
		}
		waited = waiting(t, conn)
	}
	conn.Close()
	// Woken by the close of the socket: the read after it tells the error.
	if err := ended(t, waited); err == nil {
		if _, _, err := conn.ReadFromAddrPort(buf); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("a read of the closed session fails with %v, want %v", err, net.ErrClosed)
		}
	}
}

// A session of connected conns, one to each destination, cannot tell and works without.
func TestProxiedConnectedConnsCannotWait(t *testing.T) {
	conn := proxiedSession(t, &net.Dialer{})
	waited := waiting(t, conn)
	echo := addrport.Unmap(testutil.UDPEcho(t).AddrPort())
	if _, err := conn.WriteToAddrPort([]byte("x"), echo); err != nil {
		t.Fatal(err)
	}
	if err := ended(t, waited); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("the wait ends with %v, want %v", err, errors.ErrUnsupported)
	}
	buf := make([]byte, 64)
	n, source, err := conn.ReadFromAddrPort(buf)
	if err != nil || string(buf[:n]) != "x" || addrport.Unmap(source) != echo {
		t.Fatalf("read %q from %v, %v, want x from %v", buf[:n], source, err, echo)
	}
}

// A symmetric session dials each destination, though its first conn could reach them all: each may go another way.
func TestProxiedSymmetricDialsEachDestination(t *testing.T) {
	dialer := &echoDialer{}
	conn := session(t, proxied(dialer, udpflow.ProxiedOptions{Symmetric: true}), &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000})
	buf := make([]byte, 64)
	want := []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"}
	for _, target := range want {
		if _, err := addrport.WriteTo(conn, []byte(target), netip.MustParseAddrPort(target)); err != nil {
			t.Fatal(err)
		}
		n, source, err := addrport.ReadFrom(conn, buf)
		if err != nil || string(buf[:n]) != target || source.String() != target {
			t.Fatalf("read %q from %v, %v, want %s", buf[:n], source, err, target)
		}
	}
	if got := dialer.dialed(); !slices.Equal(got, want) {
		t.Fatalf("dialled %v, want each of %v", got, want)
	}
}

// A session closed before it sent a datagram ends the wait for one.
func TestProxiedWaitEndsWithClose(t *testing.T) {
	conn := proxiedSession(t, openDialer{})
	waited := waiting(t, conn)
	conn.Close()
	if err := ended(t, waited); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("the wait ends with %v, want %v", err, net.ErrClosed)
	}
}

// socketGiver is a conn that tells of no datagram itself, but gives the socket that does, as that of a SOCKS5 hop.
type socketGiver struct {
	net.Conn
	socket net.PacketConn
}

func (g socketGiver) NetPacketConn() net.PacketConn { return g.socket }

type giverDialer struct{}

func (giverDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return socketGiver{Conn: conn, socket: conn.(*net.UDPConn)}, nil
}

// The conns of a symmetric session, one to each destination, are read by netflow, which looks for their WaitRead.
func TestAwaitDialerTellsOfADatagram(t *testing.T) {
	conn, err := awaitDialer{giverDialer{}}.DialContext(t.Context(), "udp", testutil.UDPEcho(t).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	waited := make(chan error, 1)
	go func() { waited <- flowdatagram.Waiter(conn)() }()
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := ended(t, waited); errors.Is(err, errors.ErrUnsupported) {
		t.Skip("a socket does not tell when it has a datagram on this system")
	} else if err != nil {
		t.Fatal(err)
	}
}
