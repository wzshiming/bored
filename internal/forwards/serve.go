package forwards

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bridge"
)

// New returns what relays a connection to target, dialled with dialer, until either is done or ctx ends.
func New(ctx context.Context, target config.Address, dialer bridge.Dialer) (serve func(net.Conn), err error) {
	if target == "" {
		return nil, errors.New("forward target is empty")
	}
	return func(conn net.Conn) {
		remote, err := dialer.DialContext(dial.ClientContext(ctx, conn), "tcp", target.String())
		if err != nil {
			conn.Close()
			return
		}
		pipe(ctx, conn, remote)
	}, nil
}

// pipe copies between client and remote both ways until both directions end or ctx is done, then closes both. A
// direction that ends cleanly half-closes its destination where it can, so the other direction may still finish.
func pipe(ctx context.Context, client, remote net.Conn) {
	closeBoth := func() {
		client.Close()
		remote.Close()
	}
	defer closeBoth()
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	done := make(chan bool, 2)
	copyConn := func(dst, src net.Conn) {
		buffer := dial.Buffers.Get()
		_, err := io.CopyBuffer(dst, src, buffer)
		dial.Buffers.Put(buffer)
		halfClosed := false
		if closer, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			halfClosed = closer.CloseWrite() == nil
		}
		done <- halfClosed
	}
	go copyConn(client, remote)
	go copyConn(remote, client)
	if !<-done {
		closeBoth()
	}
	<-done
}
