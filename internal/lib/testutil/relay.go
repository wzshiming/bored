package testutil

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/netflow"
)

// ClientAddr is the client address in ctx as a string, empty without one.
func ClientAddr(ctx context.Context) string {
	if addr := netflow.ClientAddr(ctx); addr != nil {
		return addr.String()
	}
	return ""
}

// TCPServer serves every connection to a loopback TCP listener with serve until the test ends, then closes them,
// and returns the listener's address.
func TCPServer(t testing.TB, serve func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		var connections sync.WaitGroup
		defer connections.Wait()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer connections.Done()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				serve(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		listener.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("target server did not stop")
		}
	})
	return listener.Addr().String()
}

// UDPSourceEcho answers every datagram with "<payload>|<sender port>".
func UDPSourceEcho(t testing.TB) net.Addr {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := fmt.Sprintf("%s|%d", buf[:n], from.(*net.UDPAddr).Port)
			conn.WriteTo([]byte(reply), from)
		}
	}()
	return conn.LocalAddr()
}

// RecordingPacketConn records the destinations written to and signals its first Close.
type RecordingPacketConn struct {
	net.PacketConn
	mu           sync.Mutex
	destinations []net.Addr
	closeOnce    sync.Once
	Closed       chan struct{}
}

func newRecording(conn net.PacketConn) *RecordingPacketConn {
	return &RecordingPacketConn{PacketConn: conn, Closed: make(chan struct{})}
}

func (c *RecordingPacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.destinations = append(c.destinations, addr)
	c.mu.Unlock()
	return c.PacketConn.WriteTo(payload, addr)
}

func (c *RecordingPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.Closed) })
	return c.PacketConn.Close()
}

// Destinations are those written to so far.
func (c *RecordingPacketConn) Destinations() []net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]net.Addr(nil), c.destinations...)
}

// ListenPacketCall is a call of the ListenPacket of a PacketDialer: its arguments, the client in its context and the socket.
type ListenPacketCall struct {
	Network, Address, ClientAddr string
	Conn                         *RecordingPacketConn
}

// PacketDialer dials and opens datagram sockets.
type PacketDialer struct {
	bridge.Dialer
	bridge.ListenPacketConfig
}

// RecordingDialer opens real target sockets and reports every ListenPacket call.
func RecordingDialer(calls *atomic.Int32, record chan<- ListenPacketCall) PacketDialer {
	return PacketDialer{
		Dialer: chain.Local,
		ListenPacketConfig: bridge.ListenPacketConfigFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
			calls.Add(1)
			conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
			if err != nil {
				return nil, err
			}
			recorder := newRecording(conn)
			record <- ListenPacketCall{Network: network, Address: address, ClientAddr: ClientAddr(ctx), Conn: recorder}
			return recorder, nil
		}),
	}
}

// ReceiveCall is the next call of record, failing the test when none comes.
func ReceiveCall(t testing.TB, record <-chan ListenPacketCall) ListenPacketCall {
	t.Helper()
	select {
	case call := <-record:
		return call
	case <-time.After(5 * time.Second):
		t.Fatal("the dialer's ListenPacket was not called")
		return ListenPacketCall{}
	}
}
