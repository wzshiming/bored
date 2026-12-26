package metrics

import (
	"io"
	"syscall"

	"golang.org/x/sys/windows"
)

// writtenAtOnce is the most bytes one write to dst is to take: the send buffer of a socket, as a write of more completes
// only once the peer has acknowledged most of it, with nothing on its way until the next one.
func writtenAtOnce(dst io.Writer) int {
	conn, ok := dst.(syscall.Conn)
	if !ok {
		return bulkBufferSize
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return bulkBufferSize
	}
	size := 0
	if raw.Control(func(fd uintptr) {
		size, err = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_SNDBUF)
	}) != nil || err != nil {
		return bulkBufferSize
	}
	return size
}
