//go:build !unix

package await

import "net"

// newAhead is nil: a read here starts with the buffer it is to fill, so that the wait cannot read.
func newAhead(*net.UDPConn) net.PacketConn { return nil }
