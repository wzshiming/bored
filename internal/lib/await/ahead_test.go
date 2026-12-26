package await

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/wzshiming/netflow/addrport"
)

func aheadPair(t *testing.T) (ahead net.PacketConn, peer *net.UDPConn) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	other, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	return Ahead(socket), other.(*net.UDPConn)
}

func TestAheadReadsEachDatagramOnce(t *testing.T) {
	ahead, peer := aheadPair(t)
	wait := Of(ahead)
	from := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, payload := range []string{"one", "", "three"} {
		if _, err := peer.WriteTo([]byte(payload), ahead.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	p := make([]byte, 16)
	for i, want := range []string{"one", "", "three"} {
		// The second wait before the read finds the same datagram, and the last read goes without a wait.
		for range 2 - i {
			if err := wait.WaitRead(); err != nil {
				t.Fatal(err)
			}
		}
		n, source, err := addrport.ReadFrom(ahead, p)
		if err != nil || string(p[:n]) != want || source != from {
			t.Fatalf("read %d = %q from %v, %v; want %q from %v", i, p[:n], source, err, want, from)
		}
	}
}

// A read into a buffer too short for the datagram does as that of a plain socket: it cuts it, which only Windows tells
// with an error, and without the source then.
func TestAheadCutsALongDatagramAsASocketDoes(t *testing.T) {
	ahead, peer := aheadPair(t)
	plain, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	type result struct {
		read   string
		source string
		failed bool
	}
	read := func(conn net.PacketConn) result {
		t.Helper()
		if _, err := peer.WriteTo([]byte("a long one"), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := Of(conn).WaitRead(); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 6)
		n, source, err := conn.ReadFrom(p)
		r := result{read: string(p[:n]), failed: err != nil}
		if source != nil {
			r.source = source.String()
		}
		return r
	}
	got, want := read(ahead), read(plain)
	if got != want || got.read != "a long" {
		t.Fatalf("read %+v, a plain socket %+v", got, want)
	}
	if runtime.GOOS != "windows" && (got.failed || got.source != peer.LocalAddr().String()) {
		t.Fatalf("read %+v, want it from %v without an error", got, peer.LocalAddr())
	}
}

func TestAheadWaitEndsWithTheDeadlineAndTheSocket(t *testing.T) {
	ahead, peer := aheadPair(t)
	wait := Of(ahead)
	p := make([]byte, 16)
	ahead.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	wait.WaitRead()
	if _, _, err := addrport.ReadFrom(ahead, p); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past the deadline = %v", err)
	}
	ahead.SetReadDeadline(time.Time{})
	peer.WriteTo([]byte("x"), ahead.LocalAddr())
	wait.WaitRead()
	if n, _, err := addrport.ReadFrom(ahead, p); err != nil || n != 1 {
		t.Fatalf("read after the deadline = %d, %v", n, err)
	}
	time.AfterFunc(10*time.Millisecond, func() { ahead.Close() })
	wait.WaitRead()
	if _, _, err := addrport.ReadFrom(ahead, p); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read once closed = %v", err)
	}
}

func TestAheadWrites(t *testing.T) {
	ahead, peer := aheadPair(t)
	to := peer.LocalAddr().(*net.UDPAddr)
	if _, err := addrport.WriteTo(ahead, []byte("a"), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(to.Port))); err != nil {
		t.Fatal(err)
	}
	if _, err := ahead.WriteTo([]byte("b"), to); err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	p := make([]byte, 16)
	for _, want := range []string{"a", "b"} {
		if n, _, err := peer.ReadFrom(p); err != nil || string(p[:n]) != want {
			t.Fatalf("the peer reads %q, %v; want %q", p[:n], err, want)
		}
	}
}
