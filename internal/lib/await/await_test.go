package await

import (
	"errors"
	"net"
	"testing"
	"time"
)

// wrapper wraps a socket as what embeds a Reader does.
type wrapper struct {
	Reader
	net.PacketConn
}

func TestReaderWaitsAsTheConnItWraps(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	inner := wrapper{Of(socket), socket}
	// A wrapper of a wrapper tells as well.
	outer := wrapper{Of(inner), inner}
	if inner.wait == nil {
		t.Skip("a socket does not tell when it has a datagram on this system")
	}
	waited := make(chan error, 1)
	go func() { waited <- outer.WaitRead() }()
	select {
	case err := <-waited:
		t.Fatalf("the wait ends with %v before there is a datagram", err)
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := socket.WriteTo([]byte("x"), socket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the wait goes on with a datagram there")
	}
}

// giver gives the socket it wraps, as an association of a SOCKS5 hop does, and relay the conn, as those of a chain do.
type giver struct {
	net.Conn
	socket net.PacketConn
}

func (g giver) NetPacketConn() net.PacketConn { return g.socket }

type relay struct{ net.Conn }

func (r relay) RelayConn() net.Conn { return r.Conn }

func TestReaderLooksBelowWhatCannotTell(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if Of(socket).wait == nil {
		t.Skip("a socket does not tell when it has a datagram on this system")
	}
	if Of(relay{relay{giver{socket: socket}}}).wait == nil {
		t.Fatal("the socket below the conns is not found")
	}
	if Of(relay{giver{}}).wait != nil {
		t.Fatal("a conn without a socket tells")
	}
}

func TestReaderOfAConnThatCannotTell(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	for name, reader := range map[string]Reader{"a pipe": Of(conn), "nothing": {}} {
		if err := reader.WaitRead(); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("the wait for %s = %v, want %v", name, err, errors.ErrUnsupported)
		}
	}
}
