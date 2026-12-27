//go:build !unix

package metrics

import "net"

// socketReader is none here, where a read starts with the buffer it is to fill: that of the conn holds it all along.
type socketReader struct{}

func newSocketReader(net.Conn, func() []byte, func()) *socketReader { return nil }

func (*socketReader) read() (int, error) { panic("unreachable") }
