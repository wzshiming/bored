package engine

import (
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/netflow/netset"
)

// assembly is a configuration as it is applied, which all that starts by it is built from.
type assembly struct {
	*Engine
	// conf is the configuration, valid and resolved.
	conf *config.Config
	// facts are what the captures go by beside their own sections, the no_proxy list among them, which matcher matches.
	facts   capture.Facts
	matcher hostmatcher.Matcher
	// fakePools tells the pools of the fake addresses apart, see capture.FakePool.Replaced.
	fakePools int
	// tunPlan and tproxyPlan are what the captures that are on take, and routes the destinations of the TUN.
	tunPlan    tun.Plan
	tproxyPlan tproxy.Plan
	routes     netset.Prefixes
	// base dials from this machine, past the captures that run.
	base      outbound.Base
	resolvers dns.Resolvers
	// transparent tells that a capture is on, whichever: base then escapes those that run at each dial, see outbound.Split,
	// so that another in its place, or beside it, changes nothing else. exposed tells that none was before: the sockets of
	// before escape none, and end.
	transparent, exposed bool
}

// assemble makes conf, valid and resolved, what is to be started: it reads its no_proxy list, plans its captures, and has
// the sockets and the fake addresses of what runs follow it. before is the configuration of what runs, nil for none. Call
// it with applyMu held.
func (a *Engine) assemble(conf, before *config.Config) *assembly {
	s := &assembly{Engine: a, conf: conf, base: outbound.Direct()}
	s.transparent = transparent(conf)
	s.exposed = before != nil && s.transparent && !transparent(before)
	noProxy := noproxy.GetList(conf.NoProxy, a.dir)
	s.matcher = hostmatcher.NewMatcher(noProxy)
	s.facts = capture.Facts{
		NoProxy:    noProxy,
		FakeRanges: dns.FakeRanges(conf.DNS.FakeIP),
		IP:         conf.IP,
	}
	if conf.TUN.Enabled {
		s.facts.TUNHosts = capture.TUNAddressHosts(conf.TUN.Addresses)
	}
	// The hosts of the hops are those this machine dials, and so resolves, itself. The ranges validated: none is refused.
	s.facts.FakeRanges, _ = a.fake.Configure(s.facts.FakeRanges, dns.FakeFilter(conf.DNS.FakeIP, slices.Concat(noproxy.Domains(noProxy), sections.ProxyHosts(conf))))
	s.fakePools = a.fake.Replaced()
	s.planCaptures()
	s.resolvers = dns.NewResolvers(conf.DNS, dns.Options{
		Direct: dns.Transport{Dialer: s.base, ListenConfig: s.base.Packets}, Way: s.queryWay, Hosts: &a.hosts,
	})
	return s
}

// transparent tells whether conf has a capture on.
func transparent(conf *config.Config) bool { return conf.TUN.Enabled || conf.TPROXY.Enabled }

// planCaptures plans the captures that are on, and points base at what escapes them. Each takes its rules as they are
// written, or the defaults.
func (s *assembly) planCaptures() {
	if s.conf.TUN.Enabled {
		s.tunPlan = tun.PlanOf(s.conf.TUN, s.facts)
		s.routes = s.tunPlan.Routes()
		// Until the TUN holds the new routes, the bypass keeps both the old and the new ones out of it.
		s.tunRoutes.Add(s.routes)
	}
	if s.conf.TPROXY.Enabled {
		s.tproxyPlan = tproxy.PlanOf(s.conf.TPROXY, s.facts)
	}
	if s.transparent {
		s.base = outbound.Split(s.tproxy.Escape(), s.bypass(s.tunRoutes.Load), &s.sockets).WithFakeIP(s.fake.Load)
	}
}
