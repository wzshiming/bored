package capture

import (
	"context"
	"net"
	"net/netip"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
)

// wrapHandler is netflow.WrapConnHandler, whose conn of a UDP session tells when it has a datagram, as the one it wraps
// does, see await.Reader: a session that waits for its client holds no buffer.
func wrapHandler(next netflow.Handler, wrap func(netflow.Flow, net.Conn) net.Conn) netflow.Handler {
	wrapped := netflow.WrapConnHandler(next, wrap)
	return netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		uf, ok := netflow.AsUDP(f)
		if !ok {
			wrapped.ServeFlow(ctx, f)
			return
		}
		inner := &awaitedFlow{UDPFlow: uf}
		netflow.WrapConnHandler(netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
			next.ServeFlow(ctx, awaitingFlow{UDPFlow: f.(netflow.UDPFlow), inner: inner})
		}), wrap).ServeFlow(ctx, inner)
	})
}

// awaitedFlow notes how to wait for the conn it accepts.
type awaitedFlow struct {
	netflow.UDPFlow
	reader await.Reader
}

func (f *awaitedFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := f.UDPFlow.AcceptUDP()
	if err == nil {
		f.reader = await.Of(conn)
	}
	return conn, err
}

// awaitingFlow is a wrapped flow, whose conn waits as the conn of inner, the flow it wraps, does.
type awaitingFlow struct {
	netflow.UDPFlow
	inner *awaitedFlow
}

func (f awaitingFlow) AcceptUDP() (netflow.UDPConn, error) {
	conn, err := f.UDPFlow.AcceptUDP()
	if err != nil {
		return nil, err
	}
	return awaitingConn{UDPConn: conn, Reader: f.inner.reader}, nil
}

type awaitingConn struct {
	netflow.UDPConn
	await.Reader
}

// ReadFromAddrPort reads as ReadFrom does, see package addrport.
func (c awaitingConn) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.UDPConn, p)
}

// Forward forwards the datagrams of the session as the conn it wraps does, see addrport.Forward.
func (c awaitingConn) Forward(f addrport.ForwardFunc) error { return addrport.Forward(c.UDPConn, f) }

// WriteToAddrPort writes as WriteTo does, see package addrport.
func (c awaitingConn) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(c.UDPConn, p, addr)
}
