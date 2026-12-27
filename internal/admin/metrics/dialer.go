package metrics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

type hopDialer struct {
	inner bridge.Dialer
	// counter is the counter of the hop by now: a Sync that takes the hop from the rule and one that gives it back leave
	// another, while the hop may have stayed.
	counter func() *counter
	url     string
	index   int
	role    Role
}

func (d *hopDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	started := time.Now()
	connected, err := d.inner.DialContext(ctx, network, address)
	now := time.Now()
	count := d.counter()
	count.dial(now.Sub(started), now, err)
	if trace, ok := ctx.Value(traceKey{}).(*pathTrace); ok && d.role == Forward {
		trace.mu.Lock()
		trace.urls[d.index] = d.url
		trace.mu.Unlock()
	}
	if err != nil {
		return nil, err
	}
	return newConn(connected, count, false).exposed(), nil
}

func (d *hopDialer) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	config, ok := d.inner.(bridge.ListenConfig)
	if !ok {
		return nil, fmt.Errorf("metrics: dialer does not support listening: %w", errors.ErrUnsupported)
	}
	listening, err := config.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &listener{Listener: listening, count: d.counter()}, nil
}

type traceKey struct{}

type pathTrace struct {
	mu   sync.Mutex
	urls map[int]string
	// exit is the hop the connection leaves from, when told.
	exit *int
	// route is the path of the route the connection leaves by, when told.
	route *string
}

// SetExit tells the dial in ctx, one a dialer of Way.WrapDialer makes, where its connection leaves the way
// of the rule: after the hop at index, by Entry.Way, or from this machine with -1. A dial that is not told
// leaves after the hops of the way itself, as that of a rule without routes does.
func SetExit(ctx context.Context, index int) {
	if trace, ok := ctx.Value(traceKey{}).(*pathTrace); ok {
		trace.mu.Lock()
		trace.exit = &index
		trace.mu.Unlock()
	}
}

// SetRoute tells the dial in ctx, one a dialer of Way.WrapDialer makes, which routes of the rule its connection
// takes, so that it is counted in the statistics of each: path is what it took at each fork it came to, joined by
// dots: the index of a route, or * where it matched none, as 2.0 for the first route of the fork after the way
// of the third, or 2.* for none of them.
func SetRoute(ctx context.Context, path string) {
	if trace, ok := ctx.Value(traceKey{}).(*pathTrace); ok {
		trace.mu.Lock()
		trace.route = &path
		trace.mu.Unlock()
	}
}

// Untraced is inner, whose dials tell what they tell, see SetExit and SetRoute, to none of the dials they are made for:
// those of a DNS query, for one, which another way than theirs carries.
func Untraced(inner bridge.Dialer) bridge.Dialer {
	return untracedDialer{inner}
}

type untracedDialer struct {
	bridge.Dialer
}

// Listen listens as inner does, when it can.
func (d untracedDialer) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	config, ok := d.Dialer.(bridge.ListenConfig)
	if !ok {
		return nil, fmt.Errorf("metrics: dialer does not support listening: %w", errors.ErrUnsupported)
	}
	return config.Listen(ctx, network, address)
}

func (d untracedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.Dialer.DialContext(context.WithValue(ctx, traceKey{}, &pathTrace{urls: make(map[int]string)}), network, address)
}

type ruleDialer struct {
	inner bridge.Dialer
	rule  *Rule
	// way is what inner dials by.
	way *Way
}

func (d *ruleDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	trace := &pathTrace{urls: make(map[int]string)}
	ctx = context.WithValue(ctx, traceKey{}, trace)
	started := time.Now()
	connected, err := d.inner.DialContext(ctx, network, address)
	now := time.Now()
	// Lock order: trace.mu, then registry.mu. trace.mu is held while trace.urls is read,
	// as a hop dialer still running after this dial returned may write to it.
	trace.mu.Lock()
	defer trace.mu.Unlock()
	registry := d.rule.registry
	registry.mu.Lock()
	defer registry.mu.Unlock()
	exit := d.way.exit()
	if trace.exit != nil {
		exit = *trace.exit
	}
	key := targetKey{network: transport(network), address: address, via: endpoint(trace.urls[exit])}
	d.rule.count.dial(now.Sub(started), now, err)
	count := d.rule.target(key)
	count.dial(now.Sub(started), now, err)
	var routes []*counter
	route := trace.route
	if d.way.routes != d.rule.routesOf {
		// Its path is not one of the routes of the rule.
		route = nil
	}
	if route != nil {
		routes = d.rule.routesOn(*route)
		for _, route := range routes {
			route.dial(now.Sub(started), now, err)
		}
	}
	if err != nil {
		return nil, err
	}
	wrapped := newConn(connected, count, false)
	wrapped.routes = routes
	for _, route := range routes {
		route.open()
	}
	entry := &liveConn{
		rule:    d.rule,
		network: key.network,
		client:  clientAddr(ctx),
		// A client of a stream transport, such as tcp4 or unix, counts as tcp.
		clientNetwork: transport(clientNetwork(ctx)),
		target:        address,
		via:           key.via,
		path:          d.way.path(exit, trace.urls),
		route:         route,
		started:       now,
		conn:          wrapped,
	}
	if !registry.addLive(entry) {
		return wrapped.exposed(), nil
	}
	wrapped.extra = entry.count
	wrapped.onClose = func() {
		registry.mu.Lock()
		delete(registry.live, entry.id)
		registry.mu.Unlock()
	}
	return wrapped.exposed(), nil
}

// clientAddr is the address of the client in ctx, empty without one.
func clientAddr(ctx context.Context) string {
	if addr := netflow.ClientAddr(ctx); addr != nil {
		return addr.String()
	}
	return ""
}

// clientNetwork is the network of the client in ctx, such as tcp or udp, empty without one.
func clientNetwork(ctx context.Context) string {
	if addr := netflow.ClientAddr(ctx); addr != nil {
		return addr.Network()
	}
	return ""
}
