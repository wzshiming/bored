// Package engine has the features run together as the configuration file tells.
package engine

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/download"
	"github.com/wzshiming/bored/internal/engine/endpoint"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/engine/probe"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/process"
	"github.com/wzshiming/bored/internal/lib/virtual"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/metrics"
	"github.com/wzshiming/bored/internal/proxies"
	"github.com/wzshiming/bored/internal/servers"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/netflow/netset"

	// Every network and layer permuteproxy bundles, so a way hop may be any permuteproxy URI.
	_ "github.com/wzshiming/permuteproxy/protocols/all"

	systun "github.com/wzshiming/tun"
)

// Engine is the runtime: the features, put together as the configuration tells.
type Engine struct {
	// dir is the directory of the files of the runtime: the SSH host key, what it downloads and what it unpacks. The
	// relative paths of the configuration are resolved against it.
	dir string

	// applyMu serializes what applies the configuration: a file read, the retries of the captures and the downloads. It
	// guards noProxy, tunCapture, tproxyCapture and listeners.
	applyMu sync.Mutex
	// applied is the configuration applied last, resolved, see sections.Resolve; nil before the first.
	applied atomic.Pointer[config.Config]
	// noProxy is the no_proxy list the configuration was applied with, whose files may have changed since.
	noProxy []string
	// refused tells that the last configuration was not valid, and taken is when the last valid one was applied, in
	// nanoseconds of Unix time, zero before the first.
	refused atomic.Bool
	taken   atomic.Int64

	// entries runs the proxies, the forwards and the captures. tunCapture and tproxyCapture are the captures it started
	// last, and listeners the proxies and the forwards by name, all of which take most changes while they run.
	entries       *entry.Set
	listeners     map[string]*listener
	tunCapture    *tun.Capture
	tproxyCapture *tproxy.Capture

	metrics *metrics.Registry
	// geo locates the IP addresses the routes match by where they are.
	geo *geoip.Resolver
	// locator tells the API where addresses are, by geo.
	locator *geoip.Locator
	// servers are those the hops of the configuration applied last may name.
	servers atomic.Pointer[[]servers.Listed]
	// lists are the lists of the configuration, which the routes match by name, and hostsFiles the hosts files of its
	// resolvers, by their names.
	lists, hostsFiles *lists.Manager
	// hosts are those the queries each resolver answers are answered by first.
	hosts dns.LiveHosts
	// downloads keeps what the configuration names by URL downloaded, by the ways as prober dials them.
	downloads *download.Manager
	prober    probe.Prober
	// virtual are the channels of this process, which a proxy or a forward listens on and a forward leads to.
	virtual virtual.Network
	// metricsAt serves the metrics, and apiAt the API, where the configuration tells to.
	metricsAt, apiAt endpoint.Server

	// sockets are those of the runtime while captures are turned on, each of which is made to escape a capture that comes
	// up or takes other rules, see escape.
	sockets outbound.Sockets
	// epoch counts the times one could not and was closed: a hop that keeps its connection, as one over quic does, would
	// serve nothing until it noticed.
	epoch chain.Epoch
	// chains keeps the connections to the servers of the ways through the reloads that leave them as they are.
	chains chain.Chains
	// tunRoutes are the destinations the TUN captures, which the sockets of the runtime are kept out of.
	tunRoutes tun.LiveRoutes
	// fake is the pool of the fake addresses of the captures, whose addresses the dials of every way translate.
	fake capture.FakePool

	// tproxy opens the TPROXY capture, and openTUN, reconfigureTUN and serveTUN the TUN, nil being as tun.Options tells;
	// bypass is what escapes the TUN whose routes routes returns.
	tproxy         capture.TProxy
	openTUN        func(context.Context, systun.Config) (*systun.Device, error)
	reconfigureTUN func(context.Context, *systun.Device, systun.Config) ([]string, error)
	serveTUN       func(context.Context, capture.Options) error
	bypass         func(routes func() netset.Prefixes) outbound.Base

	// ctx is that of what Start runs, until Stop calls cancel, and wg waits for the reads of the downloads.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// halted is set by Stop: nothing is applied after.
	halted atomic.Bool
	// rereads are told once the files of the configuration were read again, guarded by rereadsMu, one read at a time by
	// rereadMu, see takeDownloads.
	rereadsMu, rereadMu sync.Mutex
	rereads             []func()
}

// New returns a runtime with its files in dir that runs nothing yet: Start starts it, and ApplyFile has it run a
// configuration.
func New(dir string) *Engine {
	a := &Engine{
		dir:        dir,
		metrics:    metrics.NewRegistry(),
		geo:        geoip.NewResolver(),
		lists:      lists.New(lists.LogList),
		hostsFiles: lists.NewHosts(lists.LogHostsFile),
		listeners:  map[string]*listener{},
		bypass:     outbound.Bypass,
		metricsAt:  endpoint.Server{Dir: dir},
		apiAt:      endpoint.Server{Dir: dir},
	}
	a.tproxy = &capture.DirectTProxy{Routes: a.tunRoutes.Load}
	a.fake.Expired = func() { a.reapply("") }
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.entries = entry.New(entry.Options{Retries: capture.Retries, Retry: a.reapply})
	a.locator = geoip.NewLocator(a.geo, geoip.LocatorOptions{
		Need: func() { a.downloads.Need(groupDatabases) }, Downloads: a.databaseDownloads,
		Resolve: fakeip.Resolving(a.geo.LookupHost, a.fake.Load),
	})
	a.downloads = download.New(download.Options{Through: a.prober.Through, Changed: a.takeDownloads})
	return a
}

// Start loads the SSH host key the proxies present, made at the first start, and starts the counters.
func (a *Engine) Start() {
	proxies.UseSSHHostKey(a.dir)
	go a.metrics.Run(a.ctx)
}

// Stop stops everything; nothing restarts it.
func (a *Engine) Stop() {
	a.halted.Store(true)
	a.entries.Stop()
	a.fake.Close()
	a.cancel()
	// None is read again after: Wait waits for the last.
	a.downloads.Close()
	a.metricsAt.Stop()
	a.apiAt.Stop()
	a.locator.Close()
	a.lists.Close()
	a.hostsFiles.Close()
}

// Wait waits for what Stop stopped to exit.
func (a *Engine) Wait() {
	a.entries.Wait()
	a.wg.Wait()
}

// env is what the routes ask: the addresses of a domain, which are real ones, the location of an address, the lists and
// the process of a client of this machine.
func (a *Engine) env() *route.Env {
	return &route.Env{
		Resolve: fakeip.Resolving(a.geo.ResolveHost, a.fake.Load),
		Locate:  a.geo.Locate,
		List:    a.lists.Get,
		Process: process.Of,
	}
}
