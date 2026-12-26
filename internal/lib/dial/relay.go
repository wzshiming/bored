package dial

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/wzshiming/bored/internal/lib/await"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow/addrport"
)

// relaySockets listens for the UDP associations of SOCKS5 hops, each of whose sockets has the relay of the proxy as its
// only peer, and tells the socket so, see await.Connect.
type relaySockets struct{ bridge.ListenPacketConfig }

func (l relaySockets) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	conn, err := l.ListenPacketConfig.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if _, ok := conn.(await.Connecter); !ok {
		return conn, nil
	}
	return &relaySocket{PacketConn: conn}, nil
}

type relaySocket struct {
	net.PacketConn
	connect sync.Once
}

// WriteTo writes to the relay, which the first write tells.
func (c *relaySocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.connectTo(addrport.Of(addr))
	return c.PacketConn.WriteTo(p, addr)
}

// WriteToAddrPort writes as WriteTo does; see package addrport.
func (c *relaySocket) WriteToAddrPort(p []byte, addr netip.AddrPort) (int, error) {
	c.connectTo(addr)
	return addrport.WriteTo(c.PacketConn, p, addr)
}

func (c *relaySocket) connectTo(relay netip.AddrPort) {
	c.connect.Do(func() {
		if relay.IsValid() {
			await.Connect(c.PacketConn, relay)
		}
	})
}

// ReadFromAddrPort reads as ReadFrom does; see package addrport.
func (c *relaySocket) ReadFromAddrPort(p []byte) (int, netip.AddrPort, error) {
	return addrport.ReadFrom(c.PacketConn, p)
}

// NetPacketConn is the socket, see addrport.TryWriteTo and datagram.Waiter.
func (c *relaySocket) NetPacketConn() net.PacketConn { return c.PacketConn }
