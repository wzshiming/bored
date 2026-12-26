package dial

import (
	"context"
	"log/slog"

	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	bridgeconfig "github.com/wzshiming/bridge/config"
	"github.com/wzshiming/bridge/logger"
)

// HopWrapper decorates the dialer bridge builds for one proxy URL; index is the hop's position in the way.
type HopWrapper func(index int, url string, dialer bridge.Dialer) bridge.Dialer

// init drops the log bridge has of each hop, process-wide, which would go to stdout: the dialers of the ways log their
// dials themselves.
func init() { logger.Std = slog.New(slog.DiscardHandler) }

// NewChainDialer composes a chain with lazy per-URL wrapping.
// It does not apply chain.NewEnvDialer; callers decide whether to enable environment routing.
//
// When base can ListenPacket, each SOCKS5 hop opens its UDP relay socket with base's ListenPacket, whatever hops come
// before it: only the TCP control connection goes through them. The chain's own ListenPacket binds a datagram socket
// at way[0], the node nearest the target.
func NewChainDialer(ctx context.Context, base bridge.Dialer, way []bridgeconfig.Node, wrap HopWrapper) (bridge.Dialer, error) {
	return ExtendChainDialer(ctx, base, base, way, nil, wrap)
}

// ExtendChainDialer composes way after trunk, a chain NewChainDialer or ExtendChainDialer made on base, as if its hops
// and those of trunk were one way: the last hop of way is dialed through trunk, and the SOCKS5 hops of way open
// their UDP relay sockets with base's ListenPacket as those of trunk do. Several ways may extend one trunk, whose
// hops they then share. Without hops in way it is trunk.
//
// The hops are built on first use, and again once epoch, nil for never, changed. Those replaced, and all of them once
// ctx ended, close as soon as they carry nothing: an ssh hop would otherwise stay connected.
func ExtendChainDialer(ctx context.Context, base, trunk bridge.Dialer, way []bridgeconfig.Node, epoch *chain.Epoch, wrap HopWrapper) (bridge.Dialer, error) {
	listen, _ := base.(bridge.ListenPacketConfig)
	hops := chain.BridgeChain{
		Epoch: epoch,
		HopFunc: func(ctx context.Context, index int, previous bridge.Dialer, address string) (bridge.Dialer, error) {
			if listen != nil && isSOCKS5(address) {
				// The relay socket is opened on the previous dialer, so every SOCKS5 hop gets base's.
				previous = PacketDialer{Dialer: previous, ListenPacketConfig: relaySockets{listen}}
			}
			hop, err := chain.Hop(ctx, previous, address)
			if err != nil || wrap == nil {
				return hop, err
			}
			return wrap(index, address, hop), nil
		},
	}
	return hops.BridgeChainWithConfig(ctx, trunk, way...)
}
