// Package await has the conns that wrap a socket tell when it has a datagram to read, as the socket does.
package await

import (
	"errors"

	"github.com/wzshiming/netflow/datagram"
)

// Reader is embedded in what wraps a conn, for its WaitRead: a relay takes the buffer of 64 KiB it reads a datagram into
// only once one is there, see datagram.Lender, rather than hold it as long as the session lasts.
type Reader struct{ wait func() error }

// Of is the Reader of what wraps conn.
func Of(conn any) Reader { return Reader{datagram.Waiter(conn)} }

// WaitRead waits until a read would not block or would fail; it returns errors.ErrUnsupported where the conn cannot tell.
func (r Reader) WaitRead() error {
	if r.wait == nil {
		return errors.ErrUnsupported
	}
	return r.wait()
}
