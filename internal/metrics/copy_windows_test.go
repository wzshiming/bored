package metrics

import (
	"net"
	"testing"
)

func TestWrittenAtOnceIsTheSendBuffer(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, size := range []int{64 << 10, 1 << 20} {
		if err := conn.(*net.TCPConn).SetWriteBuffer(size); err != nil {
			t.Fatal(err)
		}
		if got := writtenAtOnce(conn); got != size {
			t.Errorf("written at once with a send buffer of %d = %d", size, got)
		}
	}
	if got := writtenAtOnce(nil); got != bulkBufferSize {
		t.Errorf("written at once to no socket = %d, want %d", got, bulkBufferSize)
	}
}
