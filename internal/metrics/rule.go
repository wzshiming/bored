package metrics

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/wzshiming/bored/internal/lib/dial"
	"github.com/wzshiming/bored/internal/lib/process/sockowner"
	"github.com/wzshiming/bridge"
)

// Role is which way of a rule a hop belongs to.
type Role int

const (
	// Listen is the way a rule accepts clients through.
	Listen Role = iota
	// Forward is the way a rule dials targets through.
	Forward
)

// String is the role's name as the way label of the Prometheus metrics: listen or forward.
func (r Role) String() string {
	switch r {
	case Listen:
		return "listen"
	case Forward:
		return "forward"
	}
	return "Role(" + strconv.Itoa(int(r)) + ")"
}

// MaxTargets is how many targets a rule keeps; a new one evicts the least recently active, preferring an idle one.
const MaxTargets = 1000

// Rule is the statistics of one configured rule, kept across reloads while its name stays.
type Rule struct {
	registry *Registry
	name     string
	count    *counter
	// ways are the hops of the listen way, and those of the way with the ways of its routes after them, as
	// Entry has them: the index of a hop there is what names it.
	ways [2][]hop
	// forks is Entry.Forks.
	forks          bool
	counters       map[hopKey]*counter
	targets        map[targetKey]*target
	targetsEvicted int64
	// routes count the connections by the routes they take, keyed by the path to each, see SetRoute; routesOf is
	// the Entry.Routes they are of: other routes start them afresh.
	routes   map[string]*counter
	routesOf string
	// local are the rule's TUN addresses, the client addresses of connections arriving through the TUN.
	local []netip.Addr
}

type hopKey struct {
	role  Role
	index int
	url   string
}

type hop struct {
	// urls are the redacted URLs of the hop; those that redact to the same string share one counter.
	urls []urlCounter
	// parent is the index of the hop this one is dialed through, -1 for this machine.
	parent int
}

type urlCounter struct {
	url   string
	count *counter
}

type targetKey struct {
	network string
	address string
	via     string
}

// target is what a rule keeps of a target.
type target struct {
	*counter
	// host is the last name of its address that was known, which outlasts the hosts forgetting it; nil without one.
	host atomic.Pointer[string]
}

// name is the name the IP of address, that of the target, was last answered for, or empty. It keeps the name.
func (t *target) name(hosts *hosts, address string) string {
	last := t.host.Load()
	if name := hosts.host(address); name != "" && (last == nil || *last != name) {
		last = &name
		t.host.Store(last)
	}
	if last == nil {
		return ""
	}
	return *last
}

func (r *Rule) syncWay(role Role, nodes []Node, counters map[hopKey]*counter) []hop {
	way := make([]hop, len(nodes))
	for index, node := range nodes {
		way[index].parent = node.Parent
		way[index].urls = make([]urlCounter, 0, len(node.URLs))
		for _, raw := range node.URLs {
			key := hopKey{role: role, index: index, url: redact(raw)}
			count := counters[key]
			if count == nil {
				count = r.counters[key]
				if count == nil {
					count = newCounter(r.registry.lastTick)
				}
				counters[key] = count
			}
			way[index].urls = append(way[index].urls, urlCounter{url: key.url, count: count})
		}
	}
	return way
}

// Way is the forward way of a rule as an Entry has it, for the dialers built by that: they may dial on once Sync gave the
// rule another, whose hops and routes they then leave alone.
type Way struct {
	rule   *Rule
	hops   []hop
	forks  bool
	routes string
}

// Of is the way of r that entry has.
func (r *Rule) Of(entry Entry) *Way {
	w := &Way{rule: r, forks: entry.Forks, routes: entry.Routes}
	for _, node := range entry.Way {
		h := hop{parent: node.Parent}
		for _, url := range node.URLs {
			h.urls = append(h.urls, urlCounter{url: redact(url)})
		}
		w.hops = append(w.hops, h)
	}
	return w
}

// way is the way of r of the moment. Call it with the registry held.
func (r *Rule) way() *Way {
	return &Way{rule: r, hops: r.ways[Forward], forks: r.forks, routes: r.routesOf}
}

// WrapDialer counts the dials and traffic of inner, which dials by w, per target and as live connections.
func (w *Way) WrapDialer(inner bridge.Dialer) bridge.Dialer {
	return &ruleDialer{inner: inner, rule: w.rule, way: w}
}

// HopWrapper is Rule.HopWrapper for the hops of w.
func (w *Way) HopWrapper() dial.HopWrapper { return w.rule.HopWrapper(Forward) }

// WrapListener counts the conns inner accepts in the rule's own stats.
func (r *Rule) WrapListener(inner net.Listener) net.Listener {
	return &listener{Listener: inner, count: r.count}
}

// WrapConn counts inner, a conn accepted from a client, in the rule's own stats until it is closed.
func (r *Rule) WrapConn(inner net.Conn) net.Conn {
	return newConn(inner, r.count, true).exposed()
}

// HopWrapper wraps the dialer of each hop of the rule's role way to count its traffic and dials.
func (r *Rule) HopWrapper(role Role) dial.HopWrapper {
	return func(index int, raw string, inner bridge.Dialer) bridge.Dialer {
		key := hopKey{role: role, index: index, url: redact(raw)}
		return &hopDialer{inner: inner, url: key.url, index: index, role: role, counter: func() *counter { return r.hopCounter(key) }}
	}
}

// hopCounter is the counter of the hop key. One the ways of the rule do not have is counted apart, until a Sync whose way
// has it takes its counter from there.
func (r *Rule) hopCounter(key hopKey) *counter {
	r.registry.mu.Lock()
	defer r.registry.mu.Unlock()
	count := r.counters[key]
	if count == nil {
		count = newCounter(r.registry.lastTick)
		r.counters[key] = count
	}
	return count
}

// target is the counter of key, added unless known, evicting a target first when the rule holds MaxTargets.
func (r *Rule) target(key targetKey) *counter {
	// A client may ask for any bytes, and one label that is not text fails the whole scrape.
	key.address = strings.ToValidUTF8(key.address, "\ufffd")
	known := r.targets[key]
	if known == nil {
		if len(r.targets) == MaxTargets {
			r.evictTarget()
		}
		known = &target{counter: newCounter(r.registry.lastTick)}
		r.targets[key] = known
	}
	known.name(&r.registry.hosts, key.address)
	return known.counter
}

// routesOn are the counters of the routes along path, see SetRoute: that of each step, added unless known.
func (r *Rule) routesOn(path string) []*counter {
	var counters []*counter
	for end := 0; end <= len(path); end++ {
		if end < len(path) && path[end] != '.' {
			continue
		}
		step := path[:end]
		count := r.routes[step]
		if count == nil {
			if r.routes == nil {
				r.routes = make(map[string]*counter)
			}
			count = newCounter(r.registry.lastTick)
			r.routes[step] = count
		}
		counters = append(counters, count)
	}
	return counters
}

// evictTarget drops the least recently active target, preferring one without open connections.
func (r *Rule) evictTarget() {
	var oldest targetKey
	var oldestTime int64
	var oldestIdle bool
	found := false
	for key, count := range r.targets {
		idle := count.active.Load() == 0
		lastActive := count.lastActive.Load()
		if !found || idle && !oldestIdle || idle == oldestIdle && lastActive < oldestTime {
			oldest, oldestTime, oldestIdle = key, lastActive, idle
			found = true
		}
	}
	delete(r.targets, oldest)
	r.targetsEvicted++
}

// exit is the hop a connection by w leaves from unless its dial tells, see SetExit: the first of the forward
// way, or -1 when the way has none of its own.
func (w *Way) exit() int {
	if w.forks {
		return -1
	}
	return 0
}

// path is the forward route of a connection that leaves from the hop at exit, from that hop back to the one this
// machine dials: its dialed hops are dialed, other hops inferred from the URLs of w.
func (w *Way) path(exit int, dialed map[int]string) []PathHop {
	way := w.hops
	path := []PathHop{}
	for index := exit; index >= 0 && index < len(way) && len(path) < len(way); index = way[index].parent {
		url, ok := dialed[index]
		if urls := way[index].urls; !ok && len(urls) > 0 {
			url = urls[0].url
			for _, candidate := range urls[1:] {
				if candidate.url != url {
					url = ""
					break
				}
			}
		}
		path = append(path, PathHop{Index: index, URL: url, Dialed: ok})
	}
	return path
}

// pending is the client socket whose process a listing looks up, or zero when client is not local to this machine.
func (r *Rule) pending(network, client string) sockowner.Socket {
	if len(r.ways[Listen]) != 0 {
		return sockowner.Socket{}
	}
	addr, err := netip.ParseAddrPort(client)
	if err != nil {
		return sockowner.Socket{}
	}
	network = transport(network)
	if ip := addr.Addr().Unmap(); ip.IsLoopback() || slices.Contains(r.local, ip) {
		return sockowner.Socket{Network: network, Addr: netip.AddrPortFrom(ip, addr.Port())}
	}
	return sockowner.Socket{}
}
