package ways

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"
)

// Options are what a dialer of a way is built with.
type Options struct {
	// Name names in the log and the errors what the dialer dials for.
	Name string
	// Way is the way, resolved, and WayName its name, empty for none.
	Way     config.Way
	WayName string
	// Base dials from this machine, the first hop as what leaves by none. When it can ListenPacket, the SOCKS5 hops open
	// their UDP relay sockets with it.
	Base bridge.Dialer
	// Channel, unless nil, takes the place of Base for the hops and for what leaves by none, as the target of a forward
	// that is a channel of this process has it. What a route of action direct, or no_proxy, lets through is not its.
	Channel bridge.Dialer
	// Epoch, unless nil, changes when the sockets of Base leave this machine another way.
	Epoch *chain.Epoch
	// Chains, unless nil, keeps the chains through the hops for the dialers built next, and ChainKey tells them from those of
	// other dialers: it differs for any other Base, Channel or CountHop.
	Chains   *chain.Chains
	ChainKey string
	// CountHop, unless nil, counts the traffic of each hop, by its index in Tree.
	CountHop dial.HopWrapper
	// OnRoute, unless nil, is told the path of routes each dial of a way with routes takes, with the ctx of the dial:
	// the index of the route at each fork it came to, or * where it matched none, joined by dots, as 2.0 for the first
	// route of the fork after that of the third, or 2.* for none of them.
	OnRoute func(ctx context.Context, path string)
	// OnExit, unless nil, is told the hop each dial of a way with routes, and of a DNS query through the way, leaves
	// from, by its index in Tree, -1 for this machine.
	OnExit func(ctx context.Context, hop int)
	// Env is what the routes ask of the lists, the domains, the addresses and the processes.
	Env *route.Env
	// Resolve, unless nil, returns the resolver the dns of the way called way names, resolver, until ctx ends: it
	// resolves the domains of the targets dialled through the hops of that way. through is the way before it resolves
	// anything, as the connections it resolves for leave by it, for the queries that go by the way itself. shared tells
	// that they do not, so that the other branches of the tree that leave by the same way take the resolver as well. A
	// nil resolver leaves the domains as they are, as one that borrows the way for its own queries needs.
	Resolve func(ctx context.Context, resolver, way string, through bridge.Dialer) (by *resolver.Resolver, shared bool, err error)
	// NoProxy, unless nil, matches the targets that leave from this machine whatever the routes. The target of a forward
	// has none: it stays on its way, including loopback addresses where that ends.
	NoProxy hostmatcher.Matcher
	// EnvShunts has NO_PROXY and ONLY_PROXY of the environment send targets from this machine rather than through hops;
	// not that of a forward either.
	EnvShunts bool
	// FakeIP returns the pool of the fake addresses of the moment, nil for none.
	FakeIP func() *fakeip.Pool
}

// NewDialer builds the way of opts as a dialer, until ctx ends: its chain, with retries and logging. Its routes fork it:
// each connection then takes the path they give it through the tree of its hops and of those of the routes, which share
// those before them, from this machine, or none. The routes match a connection by its domain, before the resolver of the way
// it then leaves by resolves that: the hops are asked for the addresses in its place. What no_proxy or a route of action
// direct lets through is dialled as it is.
func NewDialer(ctx context.Context, opts Options) (bridge.Dialer, error) {
	if opts.OnRoute == nil {
		opts.OnRoute = func(context.Context, string) {}
	}
	if opts.OnExit == nil {
		opts.OnExit = func(context.Context, int) {}
	}
	direct := dial.NewLogDialer(opts.Base, func(ctx context.Context, network, address string) {
		log.Info("Connect", "proxy", false, "address", address, "rule", opts.Name)
	})
	base := opts.Channel
	if base == nil {
		base = dial.NewLogDialer(opts.Base, func(ctx context.Context, network, address string) {
			log.Info("Use Proxy", "address", address, "rule", opts.Name)
		})
	}
	w := &builder{Options: opts, ctx: ctx, base: base, direct: direct, shared: map[namedWay]*resolver.Resolver{}}
	dialer, err := w.build()
	if err != nil {
		return nil, err
	}
	// Before the routes: what no_proxy names leaves from this machine whatever they say.
	if opts.NoProxy != nil {
		dialer = chain.NewShuntDialer(dialer, direct, opts.NoProxy)
	}
	// A client that resolved its target through the capture, as many a SOCKS5 client does, asks for a fake address,
	// which only this machine can turn back into the domain.
	return fakeip.DomainDialer(dialer, opts.FakeIP), nil
}

// namedWay is the name of a way, empty for none, and the resolver its dns names.
type namedWay struct{ name, dns string }

// builder builds the dialers of the tree of a way.
type builder struct {
	Options
	ctx context.Context
	// base dials the first hops and what leaves by none, and direct is what the routes of action direct dial through.
	base, direct bridge.Dialer
	// shared are the resolvers that do not ask through the way that leaves, which the branches share.
	shared map[namedWay]*resolver.Resolver
	// next is the index, in the tree, of the first hop built next.
	next int
}

// build is the way of w, forked by its routes.
func (w *builder) build() (bridge.Dialer, error) {
	start := trunk{Dialer: w.base, key: w.ChainKey}
	way := namedWay{name: w.WayName, dns: w.Way.DNS}
	after, own, exit, err := w.way(start, way, -1, false, w.Way.Hops)
	if err != nil {
		return nil, err
	}
	if len(w.Way.Routes) == 0 {
		return own, nil
	}
	root, err := forkOf(w.Way.Routes)
	if err != nil {
		return nil, err
	}
	root.leave, root.exit = own, exit
	if err := w.fork(root, w.Way.Routes, way, after, exit, len(w.Way.Hops) != 0); err != nil {
		return nil, err
	}
	return &treeDialer{rule: w.Name, env: w.Env, root: root, onRoute: w.OnRoute, onExit: w.OnExit}, nil
}

// trunk is a chain through some hops, or through none, and what tells it from another in Options.Chains.
type trunk struct {
	bridge.Dialer
	key string
}

// finish makes of the chain through some hops, or through none, the dialer of the connections that leave after them by way,
// from the hop at exit, -1 for this machine.
func (w *builder) finish(dialer bridge.Dialer, way namedWay, exit int, hops bool) (bridge.Dialer, error) {
	if way.dns != "" && w.Resolve != nil {
		by := w.shared[way]
		if by == nil {
			// The queries that go through the way leave where its connections do.
			resolved, shared, err := w.Resolve(w.ctx, way.dns, way.name, exitDialer{Dialer: dialer, exit: exit, onExit: w.OnExit})
			if err != nil {
				return nil, err
			}
			if by = resolved; shared {
				w.shared[way] = by
			}
		}
		if by != nil {
			dialer = resolver.Dialer(dialer, by)
		}
	}
	if w.EnvShunts && hops {
		// chain.NewEnvDialer's shunts, direct through Base: its chain.Local would re-enter a TUN.
		if chain.OnlyProxy != nil {
			dialer = chain.NewShuntDialer(w.Base, dialer, chain.OnlyProxy)
		}
		if chain.NoProxy != nil {
			dialer = chain.NewShuntDialer(dialer, w.Base, chain.NoProxy)
		}
	}
	dialer = dial.NewRetryDialer(dialer, dial.DefaultDialRetries, dial.DefaultDialBackoff, func(ctx context.Context, network, address string, attempt int, err error) {
		log.Info("Connect", "proxy", true, "address", address, "attempt", attempt, "err", err, "rule", w.Name)
	})
	return dial.NewLogDialer(dialer, func(ctx context.Context, network, address string) {
		log.Info("Connect", "proxy", true, "address", address, "rule", w.Name)
	}), nil
}

// way builds hops, those of way, after from, the chain through the hops before them, of which exit is the last and
// any tells whether there are some: it returns the chain through them all, the dialer of the connections that leave
// after them, and the last of them.
func (w *builder) way(from trunk, way namedWay, exit int, any bool, hops []config.Hop) (trunk, bridge.Dialer, int, error) {
	first := w.next
	w.next += len(hops)
	var count dial.HopWrapper
	if w.CountHop != nil {
		count = func(index int, url string, dialer bridge.Dialer) bridge.Dialer {
			return w.CountHop(first+index, url, dialer)
		}
	}
	chain := from
	if len(hops) != 0 {
		// The index is of what counts the hops.
		chain.key = fmt.Sprintf("%s %d%q", from.key, first, hops)
		var err error
		if chain.Dialer, err = w.Chains.Get(w.ctx, from.key, chain.key, func(ctx context.Context) (bridge.Dialer, error) {
			return dial.ExtendChainDialer(ctx, w.base, from.Dialer, value.Nodes(hops), w.Epoch, count)
		}); err != nil {
			return trunk{}, nil, 0, err
		}
		exit, any = first, true
	}
	leave, err := w.finish(chain.Dialer, way, exit, any)
	if err != nil {
		return trunk{}, nil, 0, err
	}
	return chain, leave, exit, nil
}

// exitDialer tells the dials it makes, those of the DNS queries a way carries for its rule, that they leave the
// way after the hop at exit, see Options.OnExit.
type exitDialer struct {
	bridge.Dialer
	exit   int
	onExit func(ctx context.Context, hop int)
}

func (d exitDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.onExit(ctx, d.exit)
	return d.Dialer.DialContext(ctx, network, address)
}

// fork gives the branches after b, compiled of routes, their dialers: those of a route of way go on through its hops
// after the chain through the hops before the fork, of which exit is the last and any tells whether there are
// some, by the way it names from this machine on, from this machine, or nowhere.
func (w *builder) fork(b *branch, routes []config.Route, way namedWay, after trunk, exit int, any bool) error {
	for i, r := range routes {
		next := b.next[i]
		switch r.Action {
		case config.ActionDirect:
			next.leave, next.exit, next.label = w.direct, -1, r.Action
			continue
		case config.ActionReject:
			next.exit, next.label = -1, r.Action
			continue
		}
		from, after, exit, any := way, after, exit, any
		if r.ForwardWay != "" {
			from, after, exit, any = namedWay{name: r.ForwardWay, dns: r.DNS}, trunk{Dialer: w.base, key: w.ChainKey}, -1, false
		}
		chain, leave, last, err := w.way(after, from, exit, any, r.Hops)
		if err != nil {
			return fmt.Errorf("routes[%d].hops: %w", i, err)
		}
		next.leave, next.exit = leave, last
		switch {
		case r.ForwardWay != "":
			next.label = "way " + r.ForwardWay
		case last < 0:
			next.label = "this machine"
		default:
			next.label = "hop " + strconv.Itoa(last+1)
		}
		if err := w.fork(next, r.Routes, from, chain, last, any || len(r.Hops) != 0); err != nil {
			return fmt.Errorf("routes[%d].%w", i, err)
		}
	}
	return nil
}
