package dial

import (
	"io"
	"sync"
)

// bufferSize is the size of the buffers that copy a connection's data.
const bufferSize = 32 * 1024

// bytesPool hands out bufferSize buffers.
type bytesPool struct {
	sync.Pool
}

func (b *bytesPool) Get() []byte {
	buf := b.Pool.Get().([]byte)
	buf = buf[:cap(buf)]
	return buf
}

func (b *bytesPool) Put(d []byte) {
	if cap(d) < bufferSize {
		return
	}
	b.Pool.Put(d)
}

// Buffers is the pool of the copy buffers of the proxies and forwarding.
var Buffers = &bytesPool{
	Pool: sync.Pool{
		New: func() interface{} {
			return make([]byte, bufferSize)
		},
	},
}

// Copy copies src to dst until EOF, as io.Copy does. It takes one of Buffers unless one of them copies by itself, as the
// conns that are counted do.
func Copy(dst io.Writer, src io.Reader) (int64, error) {
	_, from := src.(io.WriterTo)
	_, to := dst.(io.ReaderFrom)
	var buffer []byte
	if !from && !to {
		buffer = Buffers.Get()
		defer Buffers.Put(buffer)
	}
	return io.CopyBuffer(dst, src, buffer)
}
