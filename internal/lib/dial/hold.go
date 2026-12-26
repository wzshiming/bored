package dial

import (
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/netflow/addrport"
)

// packets are the datagrams of a net.PacketConn, read and written with a netip.AddrPort too, see package addrport.
type packets struct{ inner net.PacketConn }

func (p packets) ReadFrom(b []byte) (int, net.Addr, error) { return p.inner.ReadFrom(b) }

func (p packets) WriteTo(b []byte, addr net.Addr) (int, error) { return p.inner.WriteTo(b, addr) }

func (p packets) ReadFromAddrPort(b []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(p.inner, b)
}

func (p packets) WriteToAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return addrport.WriteTo(p.inner, b, addr)
}

// NetPacketConn is the conn the datagrams go through, see addrport.TryWriteTo and datagram.Waiter.
func (p packets) NetPacketConn() net.PacketConn { return p.inner }

type heldPacketConn struct {
	net.PacketConn
	packets
	release func()
}

// HoldPacketConn is inner, which calls release once closed.
func HoldPacketConn(inner net.PacketConn, release func()) net.PacketConn {
	return &heldPacketConn{PacketConn: inner, packets: packets{inner}, release: sync.OnceFunc(release)}
}

func (c *heldPacketConn) ReadFrom(b []byte) (int, net.Addr, error) { return c.packets.ReadFrom(b) }

func (c *heldPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return c.packets.WriteTo(b, addr)
}

func (c *heldPacketConn) Close() error {
	defer c.release()
	return c.PacketConn.Close()
}
