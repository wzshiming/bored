package metrics

import (
	"errors"
	"io"
	"net"
	"reflect"
	"sync"

	"github.com/wzshiming/cmux"
)

const (
	// copyBufferSize is the size of the buffers of the buffered copy of countedCopy, and the least a splice of it
	// moves.
	copyBufferSize = 32 << 10
	// spliceChunkMax is the most bytes countedCopy splices at once, before it counts them.
	spliceChunkMax = 1 << 20
)

// copyBuffers is the pool of the buffers of the buffered copy of countedCopy.
var copyBuffers = sync.Pool{New: func() any {
	buffer := make([]byte, copyBufferSize)
	return &buffer
}}

// bulkBuffers is the pool of the buffers a buffered copy takes while its reads fill one of copyBuffers.
var bulkBuffers = sync.Pool{New: func() any {
	buffer := make([]byte, bulkBufferSize)
	return &buffer
}}

// maxWrappers bounds how many wrappers a conn is looked through.
const maxWrappers = 16

// unwrap is what v, a reader or writer, reads from or writes to below the conns that count it and the wrappers that pass
// their reads, writes and copies on, as their method RelayConn() net.Conn tells, and those conns: a conn of a chain is
// counted for its rule and for its hop. What is below is a socket often, which a copy can splice. The conn a proxy
// listener told the protocol of by its first bytes, see package cmux, writes to what is below it, and reads from it once
// those bytes were read again.
func unwrap[T any](v T) (counted conns, inner T) {
	inner = v
	_, writes := any(&inner).(*io.Writer)
	for range maxWrappers {
		var next net.Conn
		var count *conn
		switch c := any(inner).(type) {
		case *conn:
			count, next = c, c.Conn
		case *fullConeConn:
			count, next = c.conn, c.conn.Conn
		case interface{ RelayConn() net.Conn }:
			next = c.RelayConn()
		case net.Conn:
			// Another type, as a conn that is none of cmux is returned as it is.
			if conn, unread := cmux.UnwrapUnreadConn(c); reflect.TypeOf(conn) != reflect.TypeOf(c) && (writes || len(unread) == 0) {
				next = conn
			}
		}
		below, ok := next.(T)
		if !ok {
			break
		}
		if count != nil {
			counted = append(counted, count)
		}
		inner = below
	}
	return counted, inner
}

// countedCopy copies src to dst until EOF, as io.Copy does, and counts in from what it reads and in to what it
// writes, either of which may be empty: src and dst are what from and to read from and write to, or the reader and
// writer of the copy themselves. It reads into a buffer of a copyReader, and counts each read and write as it comes. When
// dst is a *net.TCPConn that splices from src, and a read fills the buffer, as those of a bulk transfer do, it lets dst
// splice from src what src has received already, while that is more than a buffer, and counts each splice once it is
// through: a splice that waits for no more than src has keeps the counts as live as the reads do.
func countedCopy(to conns, dst io.Writer, from conns, src io.Reader) (written int64, err error) {
	var splicer *net.TCPConn
	var received func() int
	if spliceCopy && splices(src) {
		if splicer, _ = dst.(*net.TCPConn); splicer != nil {
			received = receivedBy(src)
		}
	}
	reader := newCopyReader(src, received == nil)
	defer reader.release()
	limited := &io.LimitedReader{R: src}
	for {
		if received != nil && reader.bulk {
			if pending := received(); pending >= copyBufferSize {
				limited.N = min(int64(pending), spliceChunkMax)
				size, err := splicer.ReadFrom(limited)
				from.recordCopied(size, true)
				to.recordCopied(size, false)
				written += size
				if err != nil || limited.N > 0 {
					// ReadFrom stops short of what src has received, without an error, only at EOF.
					return written, err
				}
				continue
			}
		}
		data, readErr := reader.read()
		if read := len(data); read > 0 {
			from.recordCopied(int64(read), true)
			wrote, writeErr := dst.Write(data)
			if wrote < 0 || wrote > read {
				wrote = 0
				if writeErr == nil {
					writeErr = errors.New("metrics: invalid write result")
				}
			}
			to.recordCopied(int64(wrote), false)
			written += int64(wrote)
			if writeErr != nil {
				return written, writeErr
			}
			if wrote != read {
				return written, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return written, nil
			}
			return written, readErr
		}
	}
}

// copyReader reads what countedCopy copies through a buffer, one of copyBuffers or, where the copy cannot splice, one of
// bulkBuffers from a read that filled it until one that would fit in the former. It holds the buffer from a read of a
// socket to the next alone: a conn that waits for its peer, as most of those open do at any time, holds none.
type copyReader struct {
	src io.Reader
	// socket reads src where it is a socket that tells when it has something, else nil.
	socket *socketReader
	// grows tells that reads in bulk take one of bulkBuffers.
	grows bool
	// bulk tells that the last read filled one of copyBuffers.
	bulk bool
	// buffer is the buffer held, of pool, nil for none.
	buffer *[]byte
	pool   *sync.Pool
}

func newCopyReader(src io.Reader, grows bool) *copyReader {
	r := &copyReader{src: src, grows: grows}
	if splices(src) {
		r.socket = newSocketReader(src.(net.Conn), r.take, r.release)
	}
	return r
}

// read reads once, into a buffer that is the caller's until the next read.
func (r *copyReader) read() (data []byte, err error) {
	var n int
	if r.socket != nil {
		r.release()
		n, err = r.socket.read()
	} else {
		n, err = r.src.Read(r.take())
	}
	if n > 0 {
		data = (*r.buffer)[:n]
	}
	r.bulk = n >= copyBufferSize
	return data, err
}

// take is the buffer for the next read, the one held if it is of the size the read takes.
func (r *copyReader) take() []byte {
	pool := &copyBuffers
	if r.grows && r.bulk {
		pool = &bulkBuffers
	}
	if r.pool != pool {
		r.release()
	}
	if r.buffer == nil {
		r.buffer, r.pool = pool.Get().(*[]byte), pool
	}
	return *r.buffer
}

// release gives the buffer held back.
func (r *copyReader) release() {
	if r.buffer != nil {
		r.pool.Put(r.buffer)
		r.buffer, r.pool = nil, nil
	}
}

// splices tells whether *net.TCPConn.ReadFrom splices from src: a TCP conn, or a stream Unix one. The conn a
// *net.TCPConn hands its WriteTo's writer, which hides its own WriteTo, is a TCP conn of a type of its own, which only
// TCP conns have the keep-alive settings of.
func splices(src io.Reader) bool {
	switch v := src.(type) {
	case *net.TCPConn:
		return true
	case *net.UnixConn:
		for _, addr := range []net.Addr{v.LocalAddr(), v.RemoteAddr()} {
			if unix, ok := addr.(*net.UnixAddr); ok && unix != nil {
				return unix.Net == "unix"
			}
		}
		return false
	case interface {
		net.Conn
		SetKeepAliveConfig(net.KeepAliveConfig) error
	}:
		return true
	}
	return false
}

// conns are the conns a copy counts in, of the conn it reads from or writes to.
type conns []*conn

// recordCopied counts size bytes read from or written to the conns, as record does.
func (c conns) recordCopied(size int64, read bool) {
	if size > 0 {
		for _, conn := range c {
			conn.record(int(size), read)
		}
	}
}
