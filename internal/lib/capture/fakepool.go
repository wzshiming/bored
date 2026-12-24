package capture

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/rule"
)

// fakeLinger is how long the addresses that are no longer given are served after the last of them was used: longer than
// programs keep an address they resolved.
const fakeLinger = 10 * time.Minute

// FakePool is the pool of fake addresses the captures that run share, so that the TUN and the TPROXY capture that run
// side by side answer the queries each captures with the addresses of the same pool, and serve the flows to them alike.
// The dials of the runtime translate its addresses, see Load. Its zero value gives no fake addresses.
//
// Fake IP turned off, or given other ranges, only stops the addresses of before from being given: the captures go on serving
// them, for the connections there are and the clients that remember one, until nothing used one for some time, a capture
// that starts anew meanwhile included. But an address of before that the other ranges hold too is let go of at once: it is to
// be given to another domain.
type FakePool struct {
	// Linger is how long that is; 0 means fakeLinger.
	Linger time.Duration
	// Expired, unless nil, is called on a goroutine of its own once addresses of before are due to be let go of, for a
	// Configure to do that and the captures to leave their ranges; without it they are let go of by themselves.
	Expired func()

	// current is the pool whose addresses the dials translate; nil while no capture gives fake addresses.
	current atomic.Pointer[fakeip.Pool]
	// tunAsker and tproxyAsker are the captures as they answer queries.
	tunAsker, tproxyAsker fakeip.Asker

	mu sync.Mutex
	// wanted are the ranges of the configuration, none when off, and filter the domains answered with real addresses.
	wanted []netip.Prefix
	filter []string
	// pools are those that are served, each before those it succeeds: the first gives its addresses unless wanted is empty,
	// and the others are retired.
	pools []*servedPool
	// replaced counts the pools dropped for one whose ranges overlap theirs, see Replaced.
	replaced int
	// tun is the TUN capture's, while it runs: what a TPROXY capture lets through of the flows to the fake addresses,
	// which it takes first whatever its rules, the TUN would take next.
	tun *liveFakeIP
	// sweeping drops the retired pools that are idle; nil without any.
	sweeping *time.Timer
	closed   bool
}

// servedPool is a pool and the ranges it was wanted with.
type servedPool struct {
	*fakeip.Pool
	ranges []netip.Prefix
}

// Load returns the pool whose addresses the dials of the runtime are to translate, as of now; nil for none.
func (p *FakePool) Load() *fakeip.Pool { return p.current.Load() }

// Configure has the captures give addresses of ranges from now on, none for no ranges, and answer the domains of filter with
// real addresses. It returns the ranges they are to take: ranges, and those of before that they still serve. It lets go of
// those that are due, unless they are wanted again: here, for what it returns to tell the captures of it.
func (p *FakePool) Configure(ranges []netip.Prefix, filter []string) ([]netip.Prefix, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.wanted, p.filter = slices.Clone(ranges), filter
	if p.dropIdleLocked(); len(p.pools) == 0 {
		return p.wanted, nil
	}
	if err := p.wantLocked(); err != nil {
		return nil, err
	}
	var served []netip.Prefix
	for _, pool := range p.pools {
		served = append(served, pool.ranges...)
	}
	return served, nil
}

// Replaced tells the pools of the moment from those of before that had the same ranges, split among them another way: the
// captures are to take them though the ranges of Configure are the same.
func (p *FakePool) Replaced() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replaced
}

// wantLocked has the first of the pools be the one of the ranges wanted, and retires the others. p.mu is held.
func (p *FakePool) wantLocked() error {
	if len(p.wanted) != 0 {
		var first *servedPool
		if i := slices.IndexFunc(p.pools, func(pool *servedPool) bool { return slices.Equal(pool.ranges, p.wanted) }); i >= 0 {
			first = p.pools[i]
			first.SetFilter(p.filter)
		} else {
			pool, err := fakeip.New(p.wanted, p.filter, &p.tunAsker, &p.tproxyAsker)
			if err != nil {
				return err
			}
			first = &servedPool{Pool: pool, ranges: p.wanted}
		}
		pools := []*servedPool{first}
		for _, pool := range p.pools {
			// An address in the ranges of both would be of two domains.
			if pool == first {
				continue
			}
			if overlap(pool.ranges, first.ranges) {
				pool.Retire()
				p.replaced++
				continue
			}
			pools = append(pools, pool)
		}
		p.pools = pools
		first.Resume()
	}
	for i, pool := range p.pools {
		if i != 0 || len(p.wanted) == 0 {
			pool.Retire()
		}
	}
	p.linkLocked()
	return nil
}

func overlap(a, b []netip.Prefix) bool {
	return slices.ContainsFunc(a, func(prefix netip.Prefix) bool { return slices.ContainsFunc(b, prefix.Overlaps) })
}

// linkLocked has each of the pools serve those after it, the dials translate the addresses of all while a capture does, and
// the retired ones be dropped once they are idle. p.mu is held.
func (p *FakePool) linkLocked() {
	// The last first: none succeeds itself at any time, and none goes without those it serves already.
	var next *fakeip.Pool
	for _, pool := range slices.Backward(p.pools) {
		pool.Succeed(next)
		next = pool.Pool
	}
	if p.current.Load() != nil {
		p.current.Store(p.firstLocked())
	}
	retired := len(p.pools) > 1 || len(p.pools) == 1 && len(p.wanted) == 0
	if retired && p.sweeping == nil && !p.closed {
		p.sweeping = time.AfterFunc(p.linger()/4, p.sweep)
	}
}

func (p *FakePool) firstLocked() *fakeip.Pool {
	if len(p.pools) == 0 {
		return nil
	}
	return p.pools[0].Pool
}

func (p *FakePool) linger() time.Duration {
	if p.Linger != 0 {
		return p.Linger
	}
	return fakeLinger
}

// sweep has the retired pools that are idle be dropped, and looks again later while there are some.
func (p *FakePool) sweep() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweeping = nil
	if p.closed {
		return
	}
	if p.Expired == nil {
		p.dropIdleLocked()
	} else if slices.ContainsFunc(p.pools, func(pool *servedPool) bool { return pool.Idle(p.linger()) }) {
		go p.Expired()
	}
	p.linkLocked()
}

// dropIdleLocked drops the retired pools that are idle, but one of the ranges wanted. p.mu is held.
func (p *FakePool) dropIdleLocked() {
	before := len(p.pools)
	p.pools = slices.DeleteFunc(p.pools, func(pool *servedPool) bool {
		return pool.Idle(p.linger()) && (len(p.wanted) == 0 || !slices.Equal(pool.ranges, p.wanted))
	})
	if len(p.pools) != before {
		p.linkLocked()
	}
}

// Close drops the pools, once the captures stopped for good or are about to.
func (p *FakePool) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed, p.pools = true, nil
	p.current.Store(nil)
	if p.sweeping != nil {
		p.sweeping.Stop()
	}
}

// tunRules are the rules the TUN that holds pool decides the flows to its fake addresses by; nil when none runs.
func (p *FakePool) tunRules(pool *fakeip.Pool) *rule.Matcher {
	p.mu.Lock()
	tun := p.tun
	p.mu.Unlock()
	if tun == nil || tun.pool != pool {
		return nil
	}
	return tun.rules.Load()
}

// open opens the pool for the capture of kind, whose flows to its addresses rules and sets decide, or takes the one of
// the same ranges an earlier or another capture opened, so that a client that holds an address of it, in its cache or a
// connection, reaches the same domain across a restart or a change of the capture; and has the dials of the runtime
// translate its addresses. nil when there are no fake addresses, not even of before.
func (p *FakePool) open(kind Kind, rules []rule.Rule, sets rule.Sets) (*liveFakeIP, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pools) == 0 && len(p.wanted) != 0 {
		if err := p.wantLocked(); err != nil {
			return nil, err
		}
	}
	pool := p.firstLocked()
	if pool == nil {
		return nil, nil
	}
	f := &liveFakeIP{pool: pool, asker: &p.tproxyAsker, servers: &fakeip.Servers{}}
	f.set(rules, sets)
	if kind == KindTUN {
		p.tun, f.asker = f, &p.tunAsker
	} else {
		f.next = func() *rule.Matcher { return p.tunRules(f.pool) }
	}
	p.current.Store(pool)
	return f, nil
}

// close tells that the capture no longer serves f, which may be nil. Its pool is kept, and the dials go on translating its
// addresses, for the capture that starts next.
func (p *FakePool) close(f *liveFakeIP) {
	if f == nil {
		return
	}
	f.asker.Over(f.servers)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tun == f {
		p.tun = nil
	}
}

// liveFakeIP is the pool of the fake addresses of a running capture, and the rules the flows to them are decided by,
// which follow the rules of the capture as an update changes them, see fakeip.Rules.
type liveFakeIP struct {
	pool  *fakeip.Pool
	rules atomic.Pointer[rule.Matcher]
	// asker is the capture as it answers queries, and servers those it then asks.
	asker   *fakeip.Asker
	servers *fakeip.Servers
	// next returns the rules of the TUN that runs beside a TPROXY capture with the same pool, see FakeIP.Next; nil for
	// the TUN.
	next func() *rule.Matcher
}

// set decides the flows to the fake addresses of f by rules and sets, those of its capture; a nil f does nothing.
func (f *liveFakeIP) set(rules []rule.Rule, sets rule.Sets) {
	if f != nil {
		f.rules.Store(rule.NewMatcher(fakeip.Rules(rules), sets))
	}
}

// take has the domains whose queries the capture answered be resolved by the servers of f from now on; a nil f does nothing.
func (f *liveFakeIP) take() {
	if f != nil {
		f.asker.Take(f.servers)
	}
}

// options are the fake addresses of f as a capture serves them, the flows the rules let through relayed with direct
// and directUDP; none for a nil f.
func (f *liveFakeIP) options(direct netflow.Dialer, directUDP netflow.PacketListener) FakeIP {
	if f == nil {
		return FakeIP{}
	}
	return FakeIP{Pool: f.pool, Asker: f.asker, Servers: f.servers, Rules: f.rules.Load, Next: f.next, Direct: direct, DirectListenConfig: directUDP}
}
