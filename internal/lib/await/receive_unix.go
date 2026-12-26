//go:build unix && (!linux || 386 || s390x)

package await

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// receive reads a datagram of fd into p.
func receive(fd uintptr, p []byte) (n int, source netip.AddrPort, err error) {
	n, from, err := unix.Recvfrom(int(fd), p, 0)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	switch from := from.(type) {
	case *unix.SockaddrInet4:
		source = netip.AddrPortFrom(netip.AddrFrom4(from.Addr), uint16(from.Port))
	case *unix.SockaddrInet6:
		source = netip.AddrPortFrom(ipv6(from.Addr, from.ZoneId), uint16(from.Port))
	}
	return n, source, nil
}
