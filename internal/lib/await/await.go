// Package await has the conns that wrap a socket tell when it has a datagram to read, as the socket does.
package await

import (
	"errors"
	"net"

	"github.com/wzshiming/netflow/datagram"
)

// Reader is embedded in what wraps a conn, for its WaitRead: a relay takes the buffer of 64 KiB it reads a datagram into
// only once one is there, see datagram.Lender, rather than hold it as long as the session lasts.
type Reader struct{ wait func() error }

// Of is the Reader of what wraps conn. Where conn cannot tell itself, the one it wraps may: that of a SOCKS5 hop gives
// its socket with NetPacketConn, and those of a chain what they pass their reads on to with RelayConn.
func Of(conn any) Reader {
	for {
		if wait := datagram.Waiter(conn); wait != nil {
			return Reader{wait}
		}
		switch wrapper := conn.(type) {
		case interface{ NetPacketConn() net.PacketConn }:
			conn = wrapper.NetPacketConn()
		case interface{ RelayConn() net.Conn }:
			conn = wrapper.RelayConn()
		default:
			return Reader{}
		}
	}
}

// WaitRead waits until a read would not block or would fail; it returns errors.ErrUnsupported where the conn cannot tell.
func (r Reader) WaitRead() error {
	if r.wait == nil {
		return errors.ErrUnsupported
	}
	return r.wait()
}
