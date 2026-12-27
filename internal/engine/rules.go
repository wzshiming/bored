package engine

import (
	"cmp"
	"encoding/json"
	"fmt"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/proxies"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/bored/internal/ways"
)

// rule is what takes connections in, a proxy, a forward, the TUN or the TPROXY capture, with the way they go out by, as
// the log and the metrics call it.
type rule struct {
	// Name is that of the proxy or the forward, config.EntryTUN or config.EntryTPROXY.
	Name string
	Kind entry.Kind
	// Listen is where a proxy or a forward listens, at the far end of Hops, those of its listen way, resolved, if any, and
	// Protocols what a proxy serves there.
	Listen    config.Address
	Hops      []config.Hop
	Protocols []config.Protocol
	// Target is the one target of a forward.
	Target config.Address
	// Way is the way it goes out by, resolved, and WayName its name, empty for this machine.
	Way     config.Way
	WayName string
}

// rulesOf are the rules of conf that run, conf being resolved: the proxies, the forwards, each in their order, then the
// captures, TPROXY first: it takes the routes of the TUN, new and old, before the TUN takes the new ones.
func rulesOf(conf *config.Config) []rule {
	var rules []rule
	byName := value.Index(conf.Ways)
	for _, proxy := range conf.Proxies {
		if proxy.IsEnabled() {
			rules = append(rules, rule{Name: proxy.Name, Kind: entry.KindProxy, Listen: proxy.Listen, Hops: byName[proxy.ListenWay].Hops, Protocols: proxies.ServedProtocols(proxy), WayName: proxy.ForwardWay})
		}
	}
	for _, forward := range conf.Forwards {
		if forward.IsEnabled() {
			rules = append(rules, rule{Name: forward.Name, Kind: entry.KindForward, Listen: forward.Listen, Hops: byName[forward.ListenWay].Hops, Target: forward.Forward, WayName: forward.ForwardWay})
		}
	}
	if conf.TPROXY.Enabled {
		rules = append(rules, rule{Name: sections.EntryTPROXY, Kind: entry.KindTPROXY, WayName: conf.TPROXY.ForwardWay})
	}
	if conf.TUN.Enabled {
		rules = append(rules, rule{Name: sections.EntryTUN, Kind: entry.KindTUN, WayName: conf.TUN.ForwardWay})
	}
	for i := range rules {
		rules[i].Way = byName[rules[i].WayName]
	}
	return rules
}

// proxies tells whether r dials what its clients ask for rather than one target.
func (r rule) proxies() bool { return r.Target == "" }

// specs are rules as the entries that run them.
func (s *assembly) specs(rules []rule) []entry.Spec {
	specs := make([]entry.Spec, len(rules))
	for i, r := range rules {
		specs[i] = entry.Spec{
			Name: r.Name, Kind: r.Kind, Listen: r.Listen.String(), Target: r.Target.String(), Remote: len(r.Hops) != 0,
			Fingerprint: s.fingerprint(r),
		}
		switch r.Kind {
		case entry.KindTUN:
			specs[i].Update = updateCapture(s, r, s.tunCapture, s.tunPlan)
			specs[i].Start = s.startTUN(r)
		case entry.KindTPROXY:
			specs[i].Update = updateCapture(s, r, s.tproxyCapture, s.tproxyPlan)
			specs[i].Start = s.startTPROXY(r)
		default:
			specs[i].Update = s.updateListener(r)
			specs[i].Start = s.startListener(r)
		}
	}
	return specs
}

// fingerprint tells what of r cannot change while it runs, so that a change starts it anew: where a proxy or a forward
// listens, and the device of a capture. The rest is replaced in what runs, see serves and leaves, and the plans of the
// captures.
func (s *assembly) fingerprint(r rule) string {
	switch r.Kind {
	case entry.KindTUN:
		return tun.Fingerprint(s.conf.TUN)
	case entry.KindTPROXY:
		return tproxy.Fingerprint(s.conf.TPROXY)
	}
	return text([]any{r.Kind, r.Listen, r.Hops})
}

// serves tells apart how r, a proxy or a forward, serves its clients: a change replaces that for those that come.
func (s *assembly) serves(r rule) string {
	return text([]any{r.Protocols, r.Target, r.proxies() && s.conf.UDP.Mode != ""})
}

// leaves tells apart how what r takes leaves: a change replaces that for the dials that come, or for the flows of a
// capture. It is its way, what that names included, whether a capture runs, whichever, and the resolvers its way resolves
// by. All but a forward, which follows neither, fold in the no-proxy list and the udp options, as do those that resolve,
// whose queries go by them; a capture folds in the fake addresses it serves, what it answers DNS by and the settings its
// flows share. The hops that did not change, nor their place, stay connected all the same, see chain.Chains.
func (s *assembly) leaves(r rule) string {
	conf, resolvers := s.conf, ways.Resolvers(r.Way)
	parts := []any{r.WayName, r.Way, r.Target.Virtual(), s.transparent}
	if r.Kind.Captures() {
		parts = append(parts, s.facts.FakeRanges, s.fakePools, conf.IP.IPv4.IsEnabled(), conf.IP.IPv6.IsEnabled())
		if name := s.captureResolver(r); name != "" {
			resolvers = append(resolvers, name)
		}
	}
	if r.proxies() || len(resolvers) != 0 {
		options := conf.UDP
		options.Idle = cmp.Or(options.Idle, config.Default().UDP.Idle)
		parts = append(parts, options, s.facts.NoProxy)
	}
	for _, name := range resolvers {
		parts = append(parts, dns.Fingerprint(conf.DNS, name, func(way string) string { return text(value.Get(conf.Ways, way)) }))
	}
	return text(parts)
}

// text is v as a string that differs for any other v.
func text(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(data)
}

// countedOf are rules, those of conf, as their statistics are kept.
func countedOf(rules []rule, conf *config.Config) []metrics.Entry {
	counted := make([]metrics.Entry, len(rules))
	for i, r := range rules {
		counted[i] = r.counted()
		if r.Kind.Captures() && conf.TUN.Enabled {
			counted[i].Local = tun.HostAddresses(conf.TUN)
		}
	}
	return counted
}

// counted is r as its statistics are kept.
func (r rule) counted() metrics.Entry {
	counted := metrics.Entry{
		Name:   r.Name,
		Listen: nodesOf(config.Way{Hops: r.Hops}),
		Way:    nodesOf(r.Way),
		Forks:  len(r.Way.Hops) == 0 && len(r.Way.Routes) != 0,
	}
	if len(r.Way.Routes) != 0 {
		counted.Routes = text(r.Way.Routes)
	}
	return counted
}

// nodesOf are the hops of way, and those of the ways of its routes, by its Tree.
func nodesOf(way config.Way) []metrics.Node {
	tree := ways.Tree(way)
	nodes := make([]metrics.Node, len(tree))
	for i, hop := range tree {
		nodes[i] = metrics.Node{URLs: hop.Hop, Parent: hop.Parent}
	}
	return nodes
}
