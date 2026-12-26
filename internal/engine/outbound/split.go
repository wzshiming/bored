package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
)

// Escape opens sockets out of the TPROXY capture that runs, and plain ones while none does.
type Escape interface {
	netflow.Dialer
	netflow.PacketListener
	// ListenPacketTo is ListenPacket for datagrams to destination, an address or a name and its port, or "" for none.
	ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error)
	// Relayed reports whether the sockets are opened out of a capture.
	Relayed() bool
}

// packetsTo opens a UDP socket for datagrams to destination first.
type packetsTo interface {
	ListenPacketTo(ctx context.Context, network, address, destination string) (net.PacketConn, error)
}

// splitEscape opens sockets through escape while a capture is up, and through dialer and packet otherwise.
type splitEscape struct {
	escape  Escape
	dialer  bridge.Dialer
	packet  netflow.PacketListener
	sockets *Sockets
}

func (s splitEscape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	since := s.sockets.change()
	var dialer bridge.Dialer = s.dialer
	if s.escape.Relayed() {
		dialer = s.escape
	}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if err := s.sockets.add(conn, strings.TrimRight(network, "46"), addrport.Of(conn.RemoteAddr()), since); err != nil {
		conn.Close()
		return nil, &net.OpError{Op: "dial", Net: network, Addr: conn.RemoteAddr(), Err: err}
	}
	return conn, nil
}

// ListenPacket returns a session whose socket opens at its first datagram, for that datagram's destination, so that it is
// bound off the TUN when the TUN routes the destination.
func (s splitEscape) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, &net.OpError{Op: "listen", Net: network, Err: net.UnknownNetworkError(network)}
	}
	return &escapePacketConn{ctx: context.WithoutCancel(ctx), split: s, network: network, address: address, opened: make(chan struct{})}, nil
}

// escapePacketConn is a UDP session of splitEscape, whose socket opens at its first datagram; later datagrams to other
// destinations go out the same socket, as one full cone mapping. Until then LocalAddr is the zero UDP address and
// ReadFrom waits for the socket, for Close or for its read deadline.
type escapePacketConn struct {
	ctx              context.Context
	split            splitEscape
	network, address string

	mu   sync.Mutex
	conn net.PacketConn
	// reader is that of conn, set with it.
	reader await.Reader
	closed bool
	// peer is the only peer, if Connect told one.
	peer                        netip.AddrPort
	readDeadline, writeDeadline time.Time
	// opened is closed once conn is set or the session closed.
	opened chan struct{}
}

// open opens the socket for the first datagram, to destination; c.mu is held.
func (c *escapePacketConn) open(destination net.Addr) error {
	var (
		conn net.PacketConn
		err  error
	)
	since := c.split.sockets.change()
	if c.split.escape.Relayed() {
		conn, err = c.split.escape.ListenPacketTo(c.ctx, c.network, c.address, destination.String())
	} else if to, ok := c.split.packet.(packetsTo); ok {
		conn, err = to.ListenPacketTo(c.ctx, c.network, c.address, destination.String())
	} else {
		conn, err = c.split.packet.ListenPacket(c.ctx, c.network, c.address)
	}
	if err != nil {
		return err
	}
	if !c.readDeadline.IsZero() {
		if err := conn.SetReadDeadline(c.readDeadline); err != nil {
			conn.Close()
			return err
		}
	}
	if !c.writeDeadline.IsZero() {
		if err := conn.SetWriteDeadline(c.writeDeadline); err != nil {
			conn.Close()
			return err
		}
	}
	if err := c.split.sockets.add(conn, "udp", addrport.Of(destination), since); err != nil {
		conn.Close()
		return err
	}
	c.conn = await.Ahead(conn)
	if c.peer.IsValid() {
		await.Connect(c.conn, c.peer)
	}
	c.reader = await.Of(c.conn)
	close(c.opened)
	return nil
}

// Connect tells the only peer of the session, for the socket to come; see await.Connect.
func (c *escapePacketConn) Connect(peer netip.AddrPort) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peer = peer
}

func (c *escapePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn, err := c.towards(addr)
	if err != nil {
		return 0, err
	}
	return conn.WriteTo(p, addr)
}

// WriteToAddrPort writes as WriteTo does, without a *net.UDPAddr for a socket that takes none; see package addrport.
func (c *escapePacketConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		var err error
		if conn, err = c.towards(net.UDPAddrFromAddrPort(addr)); err != nil {
			return 0, err
		}
	}
	return addrport.WriteTo(conn, p, addr)
}

// NetPacketConn is the socket, nil until it is open, see addrport.TryWriteTo and datagram.Waiter.
func (c *escapePacketConn) NetPacketConn() net.PacketConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

// towards is the socket, which it opens for a datagram to addr unless it is.
func (c *escapePacketConn) towards(addr net.Addr) (net.PacketConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, &net.OpError{Op: "write", Net: c.network, Addr: addr, Err: net.ErrClosed}
	}
	if c.conn == nil {
		if addr == nil {
			return nil, &net.OpError{Op: "write", Net: c.network, Err: errors.New("no destination")}
		}
		if err := c.open(addr); err != nil {
			return nil, err
		}
	}
	return c.conn, nil
}

func (c *escapePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	conn, err := c.awaited()
	if err != nil {
		return 0, nil, err
	}
	return conn.ReadFrom(p)
}

// ReadFromAddrPort reads as ReadFrom does, without a *net.UDPAddr from a socket that gives none; see package addrport.
func (c *escapePacketConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	conn, err := c.awaited()
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	return addrport.ReadFrom(conn, p)
}

// WaitRead waits until a read would not block, see datagram.Waiter; errors.ErrUnsupported where the socket cannot tell.
func (c *escapePacketConn) WaitRead() error {
	if _, err := c.awaited(); err != nil {
		return err
	}
	return c.reader.WaitRead()
}

// awaited is the socket once it is open.
func (c *escapePacketConn) awaited() (net.PacketConn, error) {
	c.mu.Lock()
	conn, closed, deadline := c.conn, c.closed, c.readDeadline
	c.mu.Unlock()
	if conn != nil && !closed {
		return conn, nil
	}
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-c.opened:
	case <-timeout:
		return nil, &net.OpError{Op: "read", Net: c.network, Err: os.ErrDeadlineExceeded}
	}
	c.mu.Lock()
	conn, closed = c.conn, c.closed
	c.mu.Unlock()
	if closed || conn == nil {
		return nil, &net.OpError{Op: "read", Net: c.network, Err: net.ErrClosed}
	}
	return conn, nil
}

func (c *escapePacketConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.conn == nil {
		close(c.opened)
		return nil
	}
	return c.conn.Close()
}

func (c *escapePacketConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return &net.UDPAddr{}
	}
	return c.conn.LocalAddr()
}

func (c *escapePacketConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

// SetReadDeadline sets the read deadline of the socket, or of the socket to come; a ReadFrom that already waits for
// the socket keeps the deadline it started with.
func (c *escapePacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	if c.conn == nil {
		return nil
	}
	return c.conn.SetReadDeadline(t)
}

func (c *escapePacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	if c.conn == nil {
		return nil
	}
	return c.conn.SetWriteDeadline(t)
}
