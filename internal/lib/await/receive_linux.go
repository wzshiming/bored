//go:build linux && !386 && !s390x

package await

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// receive reads a datagram of fd into p. unix.Recvfrom would ask the socket for its protocol after each, and allocate
// the source.
func receive(fd uintptr, p []byte) (n int, source netip.AddrPort, err error) {
	var from unix.RawSockaddrInet6
	size := uint32(unsafe.Sizeof(from))
	read, _, errno := unix.Syscall6(unix.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&p[0])), uintptr(len(p)), 0, uintptr(unsafe.Pointer(&from)), uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0, netip.AddrPort{}, errno
	}
	switch from.Family {
	case unix.AF_INET:
		from4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(&from))
		source = netip.AddrPortFrom(netip.AddrFrom4(from4.Addr), port(&from4.Port))
	case unix.AF_INET6:
		source = netip.AddrPortFrom(ipv6(from.Addr, from.Scope_id), port(&from.Port))
	}
	return int(read), source, nil
}

// port is p, which is in network byte order.
func port(p *uint16) uint16 {
	b := (*[2]byte)(unsafe.Pointer(p))
	return uint16(b[0])<<8 | uint16(b[1])
}
