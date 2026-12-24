package outbound

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// isBound tells whether the socket of raw is bound to an interface.
func isBound(raw syscall.RawConn) (bound bool) {
	raw.Control(func(fd uintptr) {
		name, err := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		bound = err == nil && name != ""
	})
	return bound
}
