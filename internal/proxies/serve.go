package proxies

import (
	"context"
	"errors"
	"net"

	"github.com/wzshiming/anyproxy"
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

// served is the address of the listener as anyproxy is told it, by which it keys the servers of the protocols: where the
// connections come from is not its business.
const served = "proxy.invalid:0"

// New returns what serves a connection by every protocol of protocols, telling them apart by its first bytes, until it is
// done or ctx ends. What the clients ask for is dialled with dialer. packets, unless nil, opens the socket to the targets of
// each SOCKS5 UDP association; else it is the ListenPacket of dialer where it has one, and a socket of this machine
// otherwise.
func New(ctx context.Context, protocols []config.Protocol, dialer bridge.Dialer, packets netflow.PacketListener) (serve func(net.Conn), err error) {
	if len(protocols) == 0 {
		return nil, errors.New("no proxy protocols to serve")
	}
	if packets != nil {
		dialer = dial.PacketDialer{Dialer: dialer, ListenPacketConfig: packets}
	}
	proxies := make([]string, 0, len(protocols))
	for _, protocol := range protocols {
		address := served
		if user := User(protocol); user != nil {
			address = user.String() + "@" + address
		}
		proxies = append(proxies, protocol.Type+"://"+address)
	}
	server, err := anyproxy.NewAnyProxy(ctx, proxies, &anyproxy.Config{Dialer: dialer, BytesPool: dial.Buffers})
	if err != nil {
		return nil, err
	}
	return server.Match(served).ServeConn, nil
}
