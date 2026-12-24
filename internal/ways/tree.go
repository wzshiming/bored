package ways

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/addrport"
	"github.com/wzshiming/netflow/sniff"
)

// routeTimeout bounds how long the routes keep a dial waiting for what they ask, the addresses of a domain and the
// location of an address; what is not known by then matches nothing.
const routeTimeout = 3 * time.Second

// branch is a part of the tree a way and its routes make: where the connections that
// come that far leave, and the fork after it.
type branch struct {
	// leave dials the connections that leave after the way, through its hops and those before them; nil refuses
	// them, and is nil too in a tree that only tells what has to be sniffed, see forkOf.
	leave bridge.Dialer
	// exit is the hop the connections leave from, by Tree, -1 for this machine.
	exit int
	// label names in the log where the connections go.
	label string
	// table matches the routes after the way, nil without them, and next are the branches they lead to, by their
	// index.
	table *route.Table
	next  []*branch
}

// forkOf compiles routes, which Check checked and Resolve resolved, and those after them, into the branches they lead
// to, which have no dialers yet: the fork after the hops of a way. It is a branch without a table for no routes.
func forkOf(routes []config.Route) (*branch, error) {
	b := &branch{}
	if len(routes) == 0 {
		return b, nil
	}
	table, err := route.CompileExprs(Exprs(routes))
	if err != nil {
		return nil, fmt.Errorf("routes%w", err)
	}
	b.table, b.next = table, make([]*branch, len(routes))
	for i, r := range routes {
		if b.next[i], err = forkOf(r.Routes); err != nil {
			return nil, fmt.Errorf("routes[%d].%w", i, err)
		}
	}
	return b, nil
}

// sniffs tells whether a route after b, at any depth, may need what sniffing finds.
func (b *branch) sniffs() bool {
	return b.table.Sniffs() || slices.ContainsFunc(b.next, (*branch).sniffs)
}

// waitsForSniff tells whether a route r comes to, from b on, cannot tell before r is sniffed.
func (b *branch) waitsForSniff(ctx context.Context, env *route.Env, r *route.Request) bool {
	_, _, result := b.follow(ctx, env, r)
	return result == route.Sniff
}

// follow takes r from b along the routes that match it, the first of each fork, to the branch it leaves from, and
// returns it with the indexes of the routes taken. The result is route.Sniff, and the branch only as far as r got,
// when a route cannot tell before r is sniffed.
func (b *branch) follow(ctx context.Context, env *route.Env, r *route.Request) (*branch, []int, route.Result) {
	var taken []int
	for b.table != nil {
		index, result := b.table.Match(ctx, env, r)
		if result == route.Sniff {
			return b, taken, route.Sniff
		}
		if index < 0 {
			break
		}
		b, taken = b.next[index], append(taken, index)
	}
	return b, taken, route.Yes
}

// treeDialer dials each connection of a rule along the path the routes of its way give it.
type treeDialer struct {
	rule string
	env  *route.Env
	root *branch
	// onRoute and onExit are those of Options.
	onRoute func(ctx context.Context, path string)
	onExit  func(ctx context.Context, hop int)
}

func (d *treeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	r := dialRequest(ctx, network, address)
	matchCtx, cancel := context.WithTimeout(ctx, routeTimeout)
	b, taken, _ := d.root.follow(matchCtx, d.env, &r)
	cancel()
	path := routePath(taken)
	if b.table != nil {
		// It matched none of the routes of the fork it came to.
		path = strings.TrimPrefix(path+"."+routeNone, ".")
	}
	d.onRoute(ctx, path)
	if len(taken) != 0 {
		log.Info("Route", "address", address, "rule", d.rule, "route", routePath(taken), "to", b.label)
	}
	if b.leave == nil {
		// As a target that refuses the connection, which a capture then resets and a proxy listener answers.
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("rejected by route %s of rule %q: %w", routePath(taken), d.rule, syscall.ECONNREFUSED)}
	}
	d.onExit(ctx, b.exit)
	return b.leave.DialContext(ctx, network, address)
}

// routeNone is the step of a route path where a connection matched none of the routes of a fork.
const routeNone = "*"

// routePath names a route by the indexes of the routes that lead to it, as 2.0: the first route after the way of
// the third.
func routePath(taken []int) string {
	parts := make([]string, len(taken))
	for i, index := range taken {
		parts[i] = strconv.Itoa(index)
	}
	return strings.Join(parts, ".")
}

// dialRequest is what is known of a dial of network to address as it comes to the dialer of a rule, which is all that
// will be: the domain and the protocol sniffing found, if its flow was sniffed, and its client are in ctx.
func dialRequest(ctx context.Context, network, address string) route.Request {
	r := route.NewRequest(network, address)
	if r.Domain == "" {
		r.Domain = netflow.Domain(ctx)
	}
	r.Protocol = string(sniff.ProtocolOf(ctx))
	r.Source, r.SourceNetwork = clientOf(ctx)
	r.Sniffed = true
	return r
}

// clientOf is the address the client of a dial connects from, as ctx tells it, and the network of its socket, which
// for the UDP a client of a proxy listener asks is its TCP.
func clientOf(ctx context.Context) (netip.AddrPort, string) {
	addr := netflow.ClientAddr(ctx)
	if addr == nil {
		return netip.AddrPort{}, ""
	}
	network := addr.Network()
	for _, family := range []string{"tcp", "udp"} {
		if strings.HasPrefix(network, family) {
			network = family
		}
	}
	return addrport.Of(addr), network
}

// flowRequest is what is known of a captured flow before it is sniffed and dialled. A flow to a fake address is known
// by its domain alone, as its dial is, see fakeip.DomainDialer.
func flowRequest(ctx context.Context, f netflow.Flow, pool *fakeip.Pool) route.Request {
	target := addrport.Unmap(f.Target())
	r := route.Request{
		Network:  f.Network(),
		Domain:   netflow.Domain(ctx),
		Addr:     target.Addr(),
		Port:     target.Port(),
		Source:   addrport.Unmap(f.Client()),
		Protocol: string(sniff.ProtocolOf(ctx)),
	}
	r.Sniffed = r.Protocol != ""
	if pool != nil && pool.Contains(r.Addr) {
		r.Addr = netip.Addr{}
	}
	return r
}
