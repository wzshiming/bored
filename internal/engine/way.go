package engine

import (
	"context"

	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/bored/internal/engine/probe"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lib/virtual"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/udp"
	"github.com/wzshiming/bored/internal/ways"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

// dialer dials by the way of r until ctx ends, its hops counted in counted; nil, for what is not running, counts nothing.
// The dials themselves are left to be counted, see metrics.Way.WrapDialer. resolves
// has the ways resolve the domains of the targets by their dns: what borrows a way, as a resolver does for its queries,
// dials its targets as they are.
func (s *assembly) dialer(ctx context.Context, r rule, counted *metrics.Way, resolves bool) (bridge.Dialer, error) {
	opts := ways.Options{
		Name: r.Name, Way: r.Way, WayName: r.WayName, Base: s.base, Epoch: &s.epoch,
		OnRoute: metrics.SetRoute, OnExit: metrics.SetExit,
		Env: s.env(), FakeIP: s.fake.Load, EnvShunts: r.proxies(),
	}
	if channel := r.Target.Virtual(); channel != "" {
		opts.Channel = virtual.Dialer{Network: &s.virtual, Name: channel}
	}
	if r.proxies() && len(s.facts.NoProxy) != 0 {
		opts.NoProxy = s.matcher
	}
	if counted != nil {
		opts.CountHop = counted.HopWrapper()
	}
	// The way of a probe is built for its one request, so it connects anew.
	if probes := counted == nil && resolves; !probes {
		opts.Chains = &s.chains
		opts.ChainKey = text([]any{r.Name, counted != nil, r.Target.Virtual(), s.transparent})
	}
	if resolves {
		opts.Resolve = func(ctx context.Context, resolver, way string, through bridge.Dialer) (*resolver.Resolver, bool, error) {
			if counted != nil {
				through = counted.WrapDialer(through)
			}
			return s.resolvers.ForWay(ctx, resolver, way, through)
		}
	}
	return ways.NewDialer(ctx, opts)
}

// packets opens the sockets of the UDP sessions of r, whose dialer is dialer, as the section udp tells, counted in
// counted unless nil. shunted tells whether no_proxy may name a destination of theirs.
func (s *assembly) packets(r rule, dialer bridge.Dialer, counted *metrics.Rule, shunted bool) netflow.PacketListener {
	opts := udp.Options{
		Name: r.Name, Base: s.base, Direct: s.base.Packets, Dialer: dialer,
		HasWay: len(r.Way.Hops) != 0 || len(r.Way.Routes) != 0, Forks: len(r.Way.Routes) != 0, Shunted: shunted,
	}
	if counted != nil {
		opts.Account = counted.WrapPacketConn
	}
	return udp.Listen(s.conf.UDP, opts)
}

// queryWay is the way called name, built until ctx ends, as the queries of the resolver called resolver take it, their UDP
// as udp.mode says. They are counted nowhere, being of no proxy, forward or capture.
func (s *assembly) queryWay(ctx context.Context, resolver, name string) (dns.Transport, error) {
	r := rule{Name: "resolver " + resolver, WayName: name, Way: value.Get(s.conf.Ways, name)}
	dialer, err := s.dialer(ctx, r, nil, false)
	if err != nil {
		return dns.Transport{}, err
	}
	// What the way tells of its dials, such as its routes, is not of the connection the query is for.
	dialer = metrics.Untraced(dialer)
	return dns.Transport{Dialer: dialer, ListenConfig: s.packets(r, dialer, nil, noproxy.MatchesCaptured(s.facts.NoProxy))}, nil
}

// probes is what the probes go by: each as a proxy of the way it names would.
func (s *assembly) probes() probe.State {
	return probe.State{
		Ways: value.Names(s.conf.Ways),
		Dialer: func(ctx context.Context, way string) (bridge.Dialer, error) {
			return s.dialer(ctx, rule{Name: "way " + way, WayName: way, Way: value.Get(s.conf.Ways, way)}, nil, true)
		},
	}
}
