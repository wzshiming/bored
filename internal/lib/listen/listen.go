package listen

import (
	"context"
	"fmt"
	"net"
	"net/url"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bored/internal/lib/handover"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lib/virtual"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"

	bridgeconfig "github.com/wzshiming/bridge/config"
)

// Options tell where to listen.
type Options struct {
	// Address is the address or the channel to listen on, the latter of Virtual.
	Address config.Address
	Virtual *virtual.Network
	// Hops, unless empty, have a server listen in place of this machine, see NewConfig: Base reaches the last of them,
	// and Wrap, unless nil, decorates each.
	Hops []config.Hop
	Base bridge.Dialer
	Wrap dial.HopWrapper
}

// New is what opens the listener opts describe, any number of times, one after another; the hops are in use until ctx
// ends.
func New(ctx context.Context, opts Options) (func(context.Context) (net.Listener, error), error) {
	config, err := NewConfig(ctx, opts.Base, value.Nodes(opts.Hops), opts.Wrap)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (net.Listener, error) {
		if channel := opts.Address.Virtual(); channel != "" {
			return opts.Virtual.Listen(channel)
		}
		listener, err := config.Listen(ctx, "tcp", opts.Address.String())
		if err != nil || len(opts.Hops) != 0 {
			return listener, err
		}
		return handover.Listener(listener), nil
	}, nil
}

// NewConfig listens at the far side of way, on this machine for an empty way. The first hop must be able to
// bind a listener, which a SOCKS hop cannot.
func NewConfig(ctx context.Context, base bridge.Dialer, way []bridgeconfig.Node, wrap dial.HopWrapper) (bridge.ListenConfig, error) {
	if len(way) == 0 {
		return chain.Local, nil
	}
	for _, address := range way[0].LB {
		hop, err := url.Parse(address)
		if err != nil {
			return nil, fmt.Errorf("the first hop cannot listen: %w", err)
		}
		switch dial.ProxyScheme(hop) {
		case "socks4", "socks4a", "socks5", "socks5h":
			// SOCKS BIND accepts one connection per request and only fails at Accept time.
			return nil, fmt.Errorf("the first hop %q cannot listen: SOCKS BIND is not a listener", hop.Redacted())
		}
	}
	dialer, err := dial.NewChainDialer(ctx, base, way, wrap)
	if err != nil {
		return nil, err
	}
	// The chain always implements Listen; hops that cannot bind fail inside Listen itself.
	listenConfig, ok := dialer.(bridge.ListenConfig)
	if !ok {
		return nil, fmt.Errorf("the first hop %T cannot listen", dialer)
	}
	return listenConfig, nil
}
