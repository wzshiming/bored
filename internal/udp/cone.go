package udp

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"

	udpflow "github.com/wzshiming/netflow/handler/udp"
)

// proxied is udpflow.Proxied, whose sockets go straight to the conn that carries a full cone session once it is dialled:
// they tell when it has a datagram, see coneConn.WaitRead, so that a session that waits for one holds no buffer, and pass
// the addresses on as netip.AddrPort, see package addrport.
func proxied(dialer bridge.Dialer, opts udpflow.ProxiedOptions) netflow.PacketListener {
	if opts.Symmetric {
		// A conn for each destination: none carries the session, whatever the first one could reach.
		return udpflow.Proxied(awaitDialer{dialer}, opts)
	}
	listen := udpflow.Proxied(coneDialer{dialer}, opts)
	return netflow.ListenPacketFunc(func(ctx context.Context, network, address string) (net.PacketConn, error) {
		c := &coneConn{decided: make(chan struct{}), closed: make(chan struct{})}
		inner, err := listen(context.WithValue(ctx, coneKey{}, c), network, address)
		if err != nil {
			return nil, err
		}
		c.PacketConn = inner
		return c, nil
	})
}

// awaitDialer has the conns it dials, each to one destination, tell when they have a datagram, see await.Reader.
type awaitDialer struct{ bridge.Dialer }

func (d awaitDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return awaitConn{Reader: await.Of(conn), Conn: conn}, nil
}

type awaitConn struct {
	await.Reader
	net.Conn
}

// coneKey is the key of the coneConn a dial is made for, in its ctx.
type coneKey struct{}

// coneDialer tells the coneConn a dial is made for of the first conn dialled, which decides whether it is full cone.
type coneDialer struct{ bridge.Dialer }

func (d coneDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, address)
	if err == nil {
		if c, ok := ctx.Value(coneKey{}).(*coneConn); ok {
			c.decide(conn)
		}
	}
	return conn, err
}

// coneConn is a socket of udpflow.Proxied, which it closes the conn of as well.
type coneConn struct {
	net.PacketConn

	once sync.Once
	// decided is closed once cone and its reader are set: cone is nil for a session that dials each destination.
	decided chan struct{}
	cone    net.PacketConn
	reader  await.Reader

	closing sync.Once
	closed  chan struct{}
	err     error
}

// decide takes conn, the first one dialled, as udpflow.Proxied does: a net.PacketConn but a *net.UDPConn, which is
// connected, reaches any destination.
func (c *coneConn) decide(conn net.Conn) {
	c.once.Do(func() {
		if packet, ok := conn.(net.PacketConn); ok {
			if _, connected := conn.(*net.UDPConn); !connected {
				c.cone, c.reader = packet, await.Of(conn)
			}
		}
		close(c.decided)
	})
}

// decidedCone is the conn that carries the session, nil while none does.
func (c *coneConn) decidedCone() net.PacketConn {
	select {
	case <-c.decided:
		return c.cone
	default:
		return nil
	}
}

// WaitRead waits until a read would not block, see datagram.Waiter; errors.ErrUnsupported where it cannot tell.
func (c *coneConn) WaitRead() error {
	select {
	case <-c.decided:
	case <-c.closed:
		return net.ErrClosed
	}
	return c.reader.WaitRead()
}

// WriteToAddrPort writes as WriteTo does, without a *net.UDPAddr for addr once the session is full cone.
func (c *coneConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	if cone := c.decidedCone(); cone != nil {
		return addrport.WriteTo(cone, p, addr)
	}
	return c.PacketConn.WriteTo(p, net.UDPAddrFromAddrPort(addr))
}

// ReadFromAddrPort reads as ReadFrom does, without a *net.UDPAddr for the source once the session is full cone.
func (c *coneConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	if cone := c.decidedCone(); cone != nil {
		return addrport.ReadFrom(cone, p)
	}
	n, addr, err := c.PacketConn.ReadFrom(p)
	return n, addrport.Of(addr), err
}

func (c *coneConn) Close() error {
	c.closing.Do(func() {
		close(c.closed)
		c.err = c.PacketConn.Close()
	})
	return c.err
}
