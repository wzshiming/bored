package engine

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/servers"
)

// ErrRefused is what ApplyFile returns for a file it cannot read or that is not valid.
var ErrRefused = errors.New("the configuration is refused")

// ApplyFile has the runtime run the configuration in file. One that is refused, with ErrRefused, changes nothing. It
// starts, stops and has take what changed the proxies, the forwards and the captures it concerns, and returns the first
// error of each it started, soon after, joined with what else failed; those that failed go on trying.
func (a *Engine) ApplyFile(file string) error {
	conf, err := config.Load(file)
	configured := 0
	if err == nil {
		configured = len(conf.Servers)
		// What names a way, or a server, that changed then changed itself, and takes the new one.
		err = sections.Resolve(conf)
	}
	if err != nil {
		a.refused.Store(true)
		return fmt.Errorf("%w: %s: %w", ErrRefused, file, err)
	}
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if a.halted.Load() {
		return nil
	}
	a.refused.Store(false)
	a.taken.Store(time.Now().UnixNano())
	a.servers.Store(new(servers.List(conf.Servers, configured)))
	return a.apply(conf, "")
}

// apply applies conf, valid and resolved. retried, unless empty, is the capture it is applied again for, the one entry to
// start again though nothing of it changed. Call it with applyMu held.
func (a *Engine) apply(conf *config.Config, retried string) error {
	before := a.applied.Swap(conf)
	// Before the captures that start serve a query, and in place for those that keep running.
	a.hosts.Set(conf.DNS, a.hostsFiles.Hosts)
	s := a.assemble(conf, before)
	a.noProxy = s.facts.NoProxy
	if s.transparent {
		// As many as can before a capture takes any, see escape.
		a.sockets.Escape(outbound.Escapes{TProxy: conf.TPROXY.Enabled, Routes: a.tunRoutes.Load()}, false)
	}
	a.prober.Configure(s.probes())
	// Before the captures and the rules that start route a connection, and in place for those that keep running.
	a.configureLists(conf)
	rules := rulesOf(conf)
	specs := s.specs(rules)
	// Before what they count dials by the new ways; what still dials by those of before is counted apart, see metrics.Way.
	a.metrics.Sync(countedOf(rules, conf))
	a.entries.Settle(specs, retried)
	a.forget(rules)
	// What starts may take over the address of an endpoint that moves or is turned off.
	a.metricsAt.Release(conf.Metrics)
	a.apiAt.Release(conf.API.Endpoint)
	err := a.entries.Start(specs)
	// A TUN that gave way to TPROXY ran until now.
	a.tunRoutes.Store(s.routes)
	err = errors.Join(err, a.serveEndpoints(conf), a.configureGeo(conf))
	// They go by the ways of conf, as prober holds them.
	a.downloads.Configure(planOf(conf, a.dir))
	return err
}

// escape has the sockets of the runtime escape the captures as they are by now, once one came up, stopped or took other
// rules. Those that cannot end, and so does what goes over them.
func (a *Engine) escape() {
	if a.sockets.Escape(outbound.Escapes{TProxy: a.tproxy.Escape().Relayed(), Routes: a.tunRoutes.Load()}, true) != 0 {
		a.epoch.Next()
	}
}

// forget lets go of the listeners of the rules that are not among rules.
func (a *Engine) forget(rules []rule) {
	names := make(map[string]bool, len(rules))
	for _, r := range rules {
		names[r.Name] = true
	}
	maps.DeleteFunc(a.listeners, func(name string, _ *listener) bool { return !names[name] })
}

// reapply applies the configuration applied last again, unless the runtime stopped. A name is that of the capture to start
// again: what else failed is then left to its own retry, if it has one.
func (a *Engine) reapply(name string) {
	a.applyMu.Lock()
	defer a.applyMu.Unlock()
	if conf := a.applied.Load(); conf != nil && !a.halted.Load() {
		// What fails is logged, and in the status, as it goes on trying.
		a.apply(conf, name)
	}
}

// reread reads the files of the configuration applied last again where they changed, the downloads included: the lists,
// the hosts files and the databases in place, without a rule or a capture starting. A no_proxy list that changed, which
// the rules are built by, has the configuration applied again.
func (a *Engine) reread() error {
	a.applyMu.Lock()
	conf := a.applied.Load()
	if conf == nil || a.halted.Load() {
		a.applyMu.Unlock()
		return nil
	}
	if !slices.Equal(noproxy.GetList(conf.NoProxy, a.dir), a.noProxy) {
		a.applyMu.Unlock()
		a.reapply("")
		return nil
	}
	defer a.applyMu.Unlock()
	a.configureLists(conf)
	return a.configureGeo(conf)
}

// configureLists makes the lists of conf those the routes match by, and its hosts files those the resolvers answer by, as
// their files are now.
func (a *Engine) configureLists(conf *config.Config) {
	a.lists.Configure(lists.Resolve(conf.Lists, a.dir))
	a.hostsFiles.Configure(sections.HostsLists(conf, a.dir))
}

// configureGeo points the resolver at the configured databases. Unchanged settings keep the loaded ones.
func (a *Engine) configureGeo(conf *config.Config) error {
	settings, err := geoip.SettingsOf(conf.GeoIP, a.dir)
	if err == nil {
		err = a.geo.Configure(settings)
	}
	if err != nil {
		return fmt.Errorf("geoip: %w", err)
	}
	return nil
}
