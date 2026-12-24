package handover

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func share(listener net.Listener) net.Listener {
	if os.Geteuid() != 0 {
		return listener
	}
	return shared{listener}
}

type shared struct{ net.Listener }

func (l shared) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// A connection it fails for, as one that is reset already, is served all the same.
	if socket, ok := conn.(syscall.Conn); ok {
		if raw, err := socket.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSESHAREUID, 1)
			})
		}
	}
	return conn, nil
}
