package dial

import (
	"context"
	"net"
	"net/netip"
	"testing"

	bridgeconfig "github.com/wzshiming/bridge/config"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow/addrport"
)

// tellingListener opens sockets that note the peer they are told.
type tellingListener struct{ told chan netip.AddrPort }

func (l tellingListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
	return tellingConn{conn, l.told}, err
}

type tellingConn struct {
	net.PacketConn
	told chan netip.AddrPort
}

func (c tellingConn) Connect(peer netip.AddrPort) { c.told <- peer }

func (c tellingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if peer := <-c.told; peer != addrport.Of(addr) {
		return 0, &net.AddrError{Err: "not the peer told before", Addr: addr.String()}
	}
	c.told <- addrport.Of(addr)
	return c.PacketConn.WriteTo(p, addr)
}

// The socket of an association is told of its relay before the first datagram, and once.
func TestRelaySocketIsToldItsPeer(t *testing.T) {
	base := PacketDialer{Dialer: &net.Dialer{}, ListenPacketConfig: tellingListener{make(chan netip.AddrPort, 1)}}
	dialer, err := NewChainDialer(t.Context(), base, []bridgeconfig.Node{{LB: []string{"socks5://" + startSOCKS5Proxy(t)}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.DialContext(t.Context(), "udp", testutil.UDPEcho(t).String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	p := make([]byte, 8)
	for range 3 {
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if n, err := conn.Read(p); err != nil || string(p[:n]) != "ping" {
			t.Fatalf("read %q, %v", p[:n], err)
		}
	}
}
