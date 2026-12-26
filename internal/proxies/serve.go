package proxies

import (
	"context"
	"errors"
	"net"
	"net/url"

	"github.com/wzshiming/anyproxy"
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/cmux"
	"github.com/wzshiming/cmux/pattern"
	"github.com/wzshiming/netflow"

	_ "github.com/wzshiming/anyproxy/init"
)

// served is the address of the listener as the servers of the protocols are told it: where the connections come from is
// not their business.
const served = "proxy.invalid:0"

// httpPatterns are what the HTTP server takes: any request, not only those of a proxy as anyproxy has it, for the others
// to be answered with an error.
var httpPatterns = append(pattern.Pattern[pattern.HTTP], pattern.Pattern[pattern.HTTP2]...)

// noBuffers is the BytesPool of the servers that relay between the conn of a client and one dialled, both counted: such
// conns copy by themselves, and the two buffers lent for each connection would lie idle as long as it lasts. io.CopyBuffer
// makes one for a copy that does need it.
type noBuffers struct{}

func (noBuffers) Get() []byte { return nil }
func (noBuffers) Put([]byte)  {}

// New returns what serves a connection by every protocol of protocols, telling them apart by its first bytes, until it is
// done or ctx ends. What the clients ask for is dialled with dialer, in a context that carries the address of the client,
// see dial.ClientContext. packets, unless nil, opens the socket to the targets of each SOCKS5 UDP association; else it is
// the ListenPacket of dialer where it has one, and a socket of this machine otherwise.
func New(ctx context.Context, protocols []config.Protocol, dialer bridge.Dialer, packets netflow.PacketListener) (serve func(net.Conn), err error) {
	if len(protocols) == 0 {
		return nil, errors.New("no proxy protocols to serve")
	}
	if packets == nil {
		packets, _ = dialer.(bridge.ListenPacketConfig)
	}
	mux := cmux.NewCMux()
	for _, protocol := range protocols {
		conf := &anyproxy.Config{
			Dialer:             dialer,
			ListenConfig:       &net.ListenConfig{},
			ListenPacketConfig: packets,
			ConnContext:        dial.ClientContext,
			BytesPool:          noBuffers{},
		}
		if user := User(protocol); user != nil {
			conf.Users = []*url.Userinfo{user}
		}
		switch protocol.Type {
		case config.ProtocolSSH:
			// Without a host key sshproxy would make an RSA key per listener, slow to make and new to the clients at
			// every start; the key of the config directory, or of the process, is given in its place.
			query, err := sshHostKey()
			if err != nil {
				return nil, err
			}
			conf.RawQueries = []string{query}
			conf.BytesPool = dial.Buffers
		case config.ProtocolShadowsocks:
			conf.BytesPool = dial.Buffers
		}
		server, patterns, err := anyproxy.NewServeConn(ctx, protocol.Type, served, conf)
		if err != nil {
			return nil, err
		}
		if protocol.Type == config.ProtocolHTTP {
			patterns = httpPatterns
		}
		// Shadowsocks has no prefix to be told by, so it takes what the others do not.
		if patterns == nil {
			err = mux.NotFound(server)
		} else {
			err = mux.HandlePrefix(server, patterns...)
		}
		if err != nil {
			return nil, err
		}
	}
	return mux.ServeConn, nil
}
