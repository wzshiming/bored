//go:build unix

package metrics

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// reading is a copyReader of conn that tells whether it holds a buffer while its read waits.
type reading struct {
	*copyReader
	mu   sync.Mutex
	held bool
}

func newReading(t *testing.T, conn net.Conn) *reading {
	t.Helper()
	r := &reading{copyReader: newCopyReader(conn, true, nil)}
	if r.socket == nil {
		t.Fatalf("a %T is not read as a socket", conn)
	}
	track := func(held bool) { r.mu.Lock(); r.held = held; r.mu.Unlock() }
	r.socket.take = func() []byte { track(true); return r.take() }
	r.socket.release = func() { r.release(); track(false) }
	return r
}

func (r *reading) holds() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held
}

type readResult struct {
	data string
	err  error
}

// start reads once in the background.
func (r *reading) start() <-chan readResult {
	done := make(chan readResult, 1)
	go func() {
		data, err := r.read()
		done <- readResult{string(data), err}
	}()
	return done
}

func TestCopyReaderHoldsNoBufferWhileItWaits(t *testing.T) {
	near, far := tcpPair(t)
	r := newReading(t, near)
	for _, message := range []string{"first", "second"} {
		done := r.start()
		time.Sleep(20 * time.Millisecond)
		if r.holds() {
			t.Fatal("the read holds a buffer while there is nothing to read")
		}
		if _, err := io.WriteString(far, message); err != nil {
			t.Fatal(err)
		}
		if got := <-done; got.err != nil || got.data != message {
			t.Fatalf("read %+v, want %q", got, message)
		}
	}
}

func TestCopyReaderEnds(t *testing.T) {
	for _, scenario := range []struct {
		name string
		end  func(near, far *net.TCPConn)
		want func(error) bool
	}{
		{"end of the stream", func(_, far *net.TCPConn) { far.CloseWrite() }, func(err error) bool { return err == io.EOF }},
		{"deadline", func(near, _ *net.TCPConn) { near.SetReadDeadline(time.Now()) }, func(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }},
		{"close", func(near, _ *net.TCPConn) { near.Close() }, func(err error) bool { return errors.Is(err, net.ErrClosed) }},
		{"reset", func(_, far *net.TCPConn) { far.SetLinger(0); far.Close() }, func(err error) bool {
			var op *net.OpError
			var call *os.SyscallError
			return errors.As(err, &op) && op.Op == "read" && op.Source != nil && op.Addr != nil && errors.As(err, &call)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			near, far := tcpPair(t)
			done := newReading(t, near).start()
			time.Sleep(10 * time.Millisecond)
			scenario.end(near, far)
			select {
			case got := <-done:
				if got.data != "" || !scenario.want(got.err) {
					t.Fatalf("the read ends with %q, %v (%T)", got.data, got.err, got.err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the read goes on")
			}
		})
	}
}
