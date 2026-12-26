package capture

import (
	"net"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/netflow/addrport"
)

// localPackets opens plain sockets, for those of a directEscape.
type localPackets struct{ net.ListenConfig }

func TestEscapeSocketWaitsForADatagram(t *testing.T) {
	escape := &directEscape{}
	escape.sockets.Store(&escapeSockets{packet: &localPackets{}})
	conn, err := escape.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*namedPacketConn); !ok {
		t.Fatalf("the socket is a %T", conn)
	}
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	await.Connect(conn, to)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	p := make([]byte, 16)
	for _, plain := range []bool{false, true} {
		if plain {
			_, err = conn.WriteTo([]byte("ping"), peer.LocalAddr())
		} else {
			_, err = addrport.WriteTo(conn, []byte("ping"), to)
		}
		if err != nil {
			t.Fatal(err)
		}
		n, from, err := peer.ReadFrom(p)
		if err != nil || string(p[:n]) != "ping" {
			t.Fatalf("the peer reads %q, %v", p[:n], err)
		}
		if _, err := peer.WriteTo([]byte("pong"), from); err != nil {
			t.Fatal(err)
		}
		if err := await.Of(conn).WaitRead(); err != nil {
			t.Fatal(err)
		}
		var source net.Addr
		if plain {
			n, source, err = conn.ReadFrom(p)
		} else {
			var ap = to
			n, ap, err = addrport.ReadFrom(conn, p)
			source = net.UDPAddrFromAddrPort(ap)
		}
		if err != nil || string(p[:n]) != "pong" || source.String() != to.String() {
			t.Fatalf("read %q from %v, %v; want pong from %v", p[:n], source, err, to)
		}
	}
}
