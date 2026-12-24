package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/netset"
)

// noEscape is an Escape while no TPROXY capture runs.
type noEscape struct {
	Escape
}

func (noEscape) Relayed() bool { return false }

func goesOn(t *testing.T, conn net.Conn) bool {
	t.Helper()
	if _, err := conn.Write([]byte("x")); err != nil {
		return false
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err == nil
}

// TestSocketsEscapeWhatComesUp opens sockets and has them escape a capture: those that can go on, the others are left until
// it took them and closed then, and one that opened meanwhile, too late, is refused.
func TestSocketsEscapeWhatComesUp(t *testing.T) {
	echo := testutil.TCPEcho(t).String()
	refused := errors.New("the capture takes it")
	var refuses atomic.Pointer[string]
	var meanwhile func()
	sockets := &Sockets{Adapt: func(conn syscall.Conn, _ string, _ netip.AddrPort, escapes Escapes) error {
		if local := refuses.Load(); escapes.TProxy && local != nil && (*local == "" || conn.(net.Conn).LocalAddr().String() == *local) {
			return refused
		}
		return nil
	}}
	base := Split(noEscape{}, New(dialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if meanwhile != nil {
			meanwhile()
		}
		return conn, err
	}), nil), sockets)
	dial := func() net.Conn {
		t.Helper()
		conn, err := base.DialContext(t.Context(), "tcp", echo)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	first, second := dial(), dial()
	local := second.LocalAddr().String()
	refuses.Store(&local)
	if failed := sockets.Escape(Escapes{TProxy: true}, false); failed != 1 || !goesOn(t, first) || !goesOn(t, second) {
		t.Fatalf("%d could not escape before the capture is up, want one, and both to go on", failed)
	}
	if failed := sockets.Escape(Escapes{TProxy: true}, true); failed != 1 || !goesOn(t, first) || goesOn(t, second) {
		t.Fatalf("%d could not escape the capture, want one, which ends alone", failed)
	}
	if failed := sockets.Escape(Escapes{TProxy: true}, true); failed != 0 {
		t.Fatalf("%d could not escape again, want the one closed forgotten", failed)
	}
	all := ""
	refuses.Store(&all)
	dial()
	meanwhile = func() { sockets.Escape(Escapes{TProxy: true}, true) }
	if conn, err := base.DialContext(t.Context(), "tcp", echo); !errors.Is(err, refused) {
		t.Fatalf("dialled %v, %v as the capture came up, want %v", conn, err, refused)
	}
}

// TestSocketsLetGoOfTheClosedOnes opens many, one after another: those closed are not held for good.
func TestSocketsLetGoOfTheClosedOnes(t *testing.T) {
	sockets := &Sockets{}
	for range 1000 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		sockets.add(conn, "udp", netip.MustParseAddrPort("192.0.2.1:9"), sockets.change())
		conn.Close()
	}
	if held := len(sockets.open); held > 64 {
		t.Fatalf("%d of 1000 closed sockets are held", held)
	}
}

// TestASocketIsBoundOffTheTUN binds a socket that is open to the interface it leaves by when the TUN takes its destination.
func TestASocketIsBoundOffTheTUN(t *testing.T) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	named := func() map[netip.Addr]string { return map[netip.Addr]string{netip.IPv4Unspecified(): "tt-none"} }
	for destination, bound := range map[string]bool{"203.0.113.1:9": true, "198.51.100.1:9": false} {
		err := adaptSocket(named)(conn, "udp", netip.MustParseAddrPort(destination), Escapes{Routes: netset.PrefixesOf(netip.MustParsePrefix("203.0.113.0/24"))})
		// The interface it is to be bound to is none.
		if (err != nil) != bound {
			t.Errorf("to %s: %v, want it bound %v", destination, err, bound)
		}
	}
}

// TestASocketBoundOffTheTUNStaysAsItIs has one opened off the TUN escape it again, which without a privilege it could not.
func TestASocketBoundOffTheTUNStaysAsItIs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a socket is bound again elsewhere")
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	routes := Escapes{Routes: netset.PrefixesOf(netip.MustParsePrefix("203.0.113.0/24"))}
	loopback := func(name string) func() map[netip.Addr]string {
		return func() map[netip.Addr]string { return map[netip.Addr]string{netip.IPv4Unspecified(): name} }
	}
	for _, name := range []string{"lo", "tt-none"} {
		if err := adaptSocket(loopback(name))(conn, "udp", netip.MustParseAddrPort("203.0.113.1:9"), routes); err != nil {
			t.Fatalf("on %s: %v", name, err)
		}
	}
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

var _ netflow.Dialer = dialFunc(nil)
