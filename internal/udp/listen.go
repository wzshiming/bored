package udp

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/netflow"

	udpflow "github.com/wzshiming/netflow/handler/udp"
)

// Options are whose UDP sessions Listen opens the sockets of, and what the settings choose among.
type Options struct {
	// Name is that of the proxy or the capture in the errors.
	Name string
	// Base dials from this machine, and Direct opens the socket of a session that leaves from it.
	Base   bridge.Dialer
	Direct netflow.PacketListener
	// Dialer dials by the way, unless HasWay is false: there is none, and mode proxy is direct then. Forks tells that the
	// way has routes, which decide each destination.
	Dialer        bridge.Dialer
	HasWay, Forks bool
	// Shunted tells that the Dialer sends some of the destinations a session may have round the way, as those of no_proxy.
	Shunted bool
	// Account, unless nil, accounts the sockets that do not go by the way, whose Dialer accounts its own. Its ctx carries the
	// client of the session, as netflow.ClientAddr reads it.
	Account func(context.Context, net.PacketConn) net.PacketConn
}

// Listen opens the sockets of UDP sessions by conf: through the Dialer of opts for mode proxy; from this machine for mode
// direct or without a way; or none.
func Listen(conf config.UDP, opts Options) netflow.PacketListener {
	idle := time.Duration(conf.Idle)
	switch {
	case conf.Mode == config.UDPModeBlock:
		return blocked(opts.Name)
	case conf.Mode == config.UDPModeDirect || !opts.HasWay:
		if conf.NAT == config.UDPNATSymmetric {
			return accounted{PacketListener: udpflow.Proxied(opts.Base, udpflow.ProxiedOptions{Symmetric: true, IdleTimeout: idle}), account: opts.Account}
		}
		return accounted{PacketListener: opts.Direct, account: opts.Account}
	}
	// The routes of the way decide each destination, whatever nat: one socket through one way could not follow them. What
	// shunts per destination, the environment too, has UDP symmetric by default to follow it.
	symmetric := opts.Forks || conf.NAT == config.UDPNATSymmetric ||
		conf.NAT == "" && (chain.OnlyProxy != nil || chain.NoProxy != nil || opts.Shunted)
	return udpflow.Proxied(opts.Dialer, udpflow.ProxiedOptions{Symmetric: symmetric, IdleTimeout: idle})
}

// accounted gives each UDP session one socket from PacketListener, accounted by account unless nil.
type accounted struct {
	netflow.PacketListener
	account func(context.Context, net.PacketConn) net.PacketConn
}

// ListenPacket opens the socket of a session with PacketListener, its ctx carrying the client of the session, as
// netflow.ClientAddr reads it, for the traffic to be attributed to its process, and accounts it.
func (l accounted) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	conn, err := l.PacketListener.ListenPacket(ctx, network, address)
	if err != nil || l.account == nil {
		return conn, err
	}
	return l.account(ctx, conn), nil
}

// blocked refuses the UDP sessions of what it names, mode being block, opening nothing.
type blocked string

func (name blocked) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return nil, fmt.Errorf("%s blocks UDP", string(name))
}
