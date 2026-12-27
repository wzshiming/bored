package metrics

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/capture"
)

// TestForwardedDatagramsAreCountedOnce counts the datagrams of a client whether they are forwarded, left to the reader or
// lost, as its reads do.
func TestForwardedDatagramsAreCountedOnce(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	client, target := netip.MustParseAddrPort("198.18.0.2:50000"), netip.MustParseAddrPort("192.0.2.1:443")
	session := capture.NewSession(4)
	wrapped := registry.Rule("rule").WrapConn(&capture.PacketConn{Session: session, Client: client, Target: target})
	closeOnCleanup(t, wrapped)
	var result error
	if err := addrport.Forward(wrapped, func([]byte, netip.AddrPort) error { return result }); err != nil {
		t.Fatal(err)
	}
	expect := func(up int64) {
		t.Helper()
		if stats := gather(t, registry).Rules[0].Stats; stats.Up != up {
			t.Fatalf("%d bytes up, want %d", stats.Up, up)
		}
	}
	session.Deliver(capture.NewDatagram([]byte("abc"), target))
	expect(3)
	result = errors.New("lost")
	session.Deliver(capture.NewDatagram([]byte("de"), target))
	expect(5)
	result = addrport.ErrWouldBlock
	session.Deliver(capture.NewDatagram([]byte("fghi"), target))
	expect(5)
	if _, _, err := addrport.ReadFrom(wrapped.(net.PacketConn), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	expect(9)
}

func TestTriedWritesOfASessionAreCounted(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	session := registry.Rule("rule").WrapPacketConn(context.Background(), socket)
	closeOnCleanup(t, session)
	_, err = addrport.TryWriteTo(session, []byte("abc"), addrport.Of(socket.LocalAddr()))
	if runtime.GOOS == "windows" {
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("TryWriteTo = %v, want errors.ErrUnsupported", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if connections := gather(t, registry).Rules[0].Connections; len(connections) != 1 || connections[0].Stats.Up != 3 {
		t.Fatalf("connections = %+v, want one with 3 bytes up", connections)
	}
}
