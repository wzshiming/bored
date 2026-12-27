package metrics

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wzshiming/bored/internal/lib/process/sockowner"
)

// tickInterval is the sampling window of the transfer rates.
const tickInterval = time.Second

// Registry holds the statistics of the enabled rules and their live connections.
type Registry struct {
	mu       sync.RWMutex
	nextID   atomic.Uint64
	since    time.Time
	lastTick time.Time
	rules    map[string]*Rule
	order    []string
	live     map[uint64]*liveConn
	// lookup finds the owners of the client sockets of local connections, keyed by socket.
	lookup    func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error)
	resolving sync.Mutex
	hosts     hosts
}

// NewRegistry is an empty registry; Sync installs its rules and Run samples its rates.
func NewRegistry() *Registry {
	now := time.Now()
	return &Registry{
		since:    now,
		lastTick: now,
		rules:    make(map[string]*Rule),
		live:     make(map[uint64]*liveConn),
		lookup:   sockowner.Lookup,
	}
}

// Node is one hop: the URLs of its proxies, and the index of the hop it is dialed through, -1 for this machine.
type Node struct {
	URLs   []string
	Parent int
}

// Entry is what the statistics of one rule are of: a proxy, a forward, the TUN or the TPROXY capture.
type Entry struct {
	Name string
	// Listen are the hops it accepts clients through, and Way those it dials targets through: the hops of its way and,
	// after them, those of the ways of its routes. The index of a hop in either is what names it.
	Listen, Way []Node
	// Forks tells that the way has no hops of its own, only those of its routes: a connection that is not told where it
	// leaves, see SetExit, then leaves from this machine.
	Forks bool
	// Routes are the routes of the way as a string, which differs for any other routes: once it does, the counts of the
	// routes start afresh.
	Routes string
	// Local are the addresses, beside loopback, its clients on this machine connect from, those of the TUN.
	Local []netip.Addr
}

// Sync installs the rules of the entries that run.
func (r *Registry) Sync(rules []Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := make(map[string]*Rule, len(rules))
	order := make([]string, 0, len(rules))
	for _, rule := range rules {
		entry := r.rules[rule.Name]
		if entry == nil {
			entry = &Rule{registry: r, name: rule.Name, count: newCounter(r.lastTick), targets: make(map[targetKey]*target)}
		}
		counters := make(map[hopKey]*counter)
		entry.ways[Listen] = entry.syncWay(Listen, rule.Listen, counters)
		entry.ways[Forward] = entry.syncWay(Forward, rule.Way, counters)
		entry.forks = rule.Forks
		// A path names another route once the routes change: their counts start afresh, and the connections that go on
		// are of none.
		if rule.Routes != entry.routesOf {
			entry.routes, entry.routesOf = nil, rule.Routes
			for _, live := range r.live {
				if live.rule == entry {
					live.route = nil
				}
			}
		}
		entry.counters = counters
		entry.local = rule.Local
		updated[rule.Name] = entry
		order = append(order, rule.Name)
	}
	r.rules = updated
	r.order = order
	for id, entry := range r.live {
		if updated[entry.rule.name] != entry.rule {
			delete(r.live, id)
		}
	}
}

// RecordDNS learns from reply, a DNS response sent to a client, the names of the addresses it answers with.
func (r *Registry) RecordDNS(reply []byte) {
	r.hosts.record(reply)
}

// Rule is the statistics of the enabled rule named name, or nil.
func (r *Registry) Rule(name string) *Rule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.rules[name]
}

// Disconnect closes the live connection id.
func (r *Registry) Disconnect(id uint64) error {
	r.mu.RLock()
	entry := r.live[id]
	r.mu.RUnlock()
	if entry == nil {
		return fmt.Errorf("connection %d not found", id)
	}
	return entry.conn.Close()
}

// Reset has every statistic start anew from zero, but the numbers of the connections that are open, and forgets the
// targets without any. The connections go on, as those opened now.
func (r *Registry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.since = now
	r.eachCounter(func(count *counter) { count.reset(r.lastTick) })
	for _, entry := range r.live {
		entry.count.reset(r.lastTick)
		entry.started = now
	}
	for _, rule := range r.rules {
		maps.DeleteFunc(rule.targets, func(_ targetKey, target *target) bool { return target.active.Load() == 0 })
		rule.targetsEvicted = 0
	}
}

// Run samples the transfer rates every tickInterval until ctx is done.
func (r *Registry) Run(ctx context.Context) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			rebaseTransferClock(now)
			r.tick(now)
		}
	}
}

func (r *Registry) tick(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastTick = now
	r.eachCounter(func(count *counter) { count.tick(now) })
	for _, entry := range r.live {
		entry.count.tick(now)
	}
}

func (r *Registry) eachCounter(visit func(*counter)) {
	for _, rule := range r.rules {
		visit(rule.count)
		for _, count := range rule.counters {
			visit(count)
		}
		for _, target := range rule.targets {
			visit(target.counter)
		}
		for _, count := range rule.routes {
			visit(count)
		}
	}
}
