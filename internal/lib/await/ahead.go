package await

import (
	"net"
	"net/netip"
)

// Ahead is conn, or, where it is a UDP socket that can, one whose WaitRead reads the datagram it waits for, which the
// next read then returns: a datagram costs one system call to receive rather than a poll and a read. The buffer it is
// read into is taken once it is there, as datagram.Lender does, so that a wait holds none.
func Ahead(conn net.PacketConn) net.PacketConn {
	if socket, ok := conn.(*net.UDPConn); ok {
		if ahead := newAhead(socket); ahead != nil {
			return ahead
		}
	}
	return conn
}

// Connecter is a packet conn that may be told its only peer: every datagram is to be written to peer, and one from
// another source may be dropped. It is told before the first datagram is written.
type Connecter interface{ Connect(peer netip.AddrPort) }

// Connect tells conn its only peer, if it is a Connecter. The socket of Ahead is connected to it on macOS, where the
// system otherwise connects and disconnects it for each datagram, which takes longer than the send itself. Elsewhere
// that gains next to nothing.
func Connect(conn net.PacketConn, peer netip.AddrPort) {
	if c, ok := conn.(Connecter); ok {
		c.Connect(peer)
	}
}
