//go:build unix

package metrics

import (
	"io"
	"net"
	"os"
	"syscall"
)

// socketReader reads a socket into a buffer it takes for the time of the read alone, and gives back when the socket has
// nothing to read yet: the wait for more holds none. It costs no more system calls than the Read of the socket, which
// tries to read before it waits as well.
type socketReader struct {
	conn net.Conn
	raw  syscall.RawConn
	// take takes the buffer to read into, and release gives it back.
	take    func() []byte
	release func()

	// try is tryRead, kept so that a read allocates nothing; n and err are what it read.
	try func(fd uintptr) bool
	n   int
	err error
}

// newSocketReader reads conn, or is nil if conn tells no descriptor.
func newSocketReader(conn net.Conn, take func() []byte, release func()) *socketReader {
	inner, ok := conn.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := inner.SyscallConn()
	if err != nil {
		return nil
	}
	r := &socketReader{conn: conn, raw: raw, take: take, release: release}
	r.try = r.tryRead
	return r
}

// read reads as the Read of the conn does, waiting for something to read, the end, the read deadline or Close.
func (r *socketReader) read() (int, error) {
	r.n, r.err = 0, nil
	if err := r.raw.Read(r.try); err != nil {
		return 0, err
	}
	switch {
	case r.err != nil:
		return 0, &net.OpError{Op: "read", Net: r.conn.LocalAddr().Network(), Source: r.conn.LocalAddr(), Addr: r.conn.RemoteAddr(), Err: os.NewSyscallError("read", r.err)}
	case r.n == 0:
		return 0, io.EOF
	}
	return r.n, nil
}

// tryRead reads fd once and tells whether that is done: not while there is nothing to read.
func (r *socketReader) tryRead(fd uintptr) bool {
	buffer := r.take()
	for {
		n, err := syscall.Read(int(fd), buffer)
		switch err {
		case nil:
			r.n = n
			return true
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			r.release()
			return false
		}
		r.err = err
		return true
	}
}
