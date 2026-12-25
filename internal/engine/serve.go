package engine

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/api"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/metrics"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/ways"
)

// serveEndpoints serves the metrics and the API where conf tells to.
func (a *Engine) serveEndpoints(conf *config.Config) error {
	return errors.Join(
		a.metricsAt.Serve("metrics", conf.Metrics, "", a.metricsHandler),
		a.apiAt.Serve("api", conf.API.Endpoint, api.Key(conf.API), func() http.Handler { return api.New(a.apiRuntime(), conf.API) }),
	)
}

// metricsHandler serves the traffic and the state of the runtime at /metrics.
func (a *Engine) metricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", metrics.NewHandler(a.metrics, metrics.NewStateCollector(metrics.State{
		Rules: a.entries.Rules,
		Reload: func() (refused bool, taken time.Time) {
			if at := a.taken.Load(); at != 0 {
				taken = time.Unix(0, at)
			}
			return a.refused.Load(), taken
		},
	})))
	return mux
}

// apiRuntime is what the API shows and acts on.
func (a *Engine) apiRuntime() api.Runtime {
	return api.Runtime{
		Status:     func() entry.Status { return entry.StatusOf(a.entries.Rules()) },
		Lists:      func() any { return a.listStatuses() },
		HostsFiles: func() any { return a.hostsFileStatuses() },
		GeoIP:      func() any { return a.locator.Databases() },
		Servers:    func() any { return a.servers.Load() },
		Locate: func(decode func(any) error) (any, error) {
			var request geoip.LocateRequest
			if err := decode(&request); err != nil {
				return nil, err
			}
			return a.locator.Locate(request)
		},
		Connections: func(only string) any { return a.metrics.Connections(only) },
		Disconnect:  a.metrics.Disconnect,
		RefreshList: a.refreshList, RefreshHostsFiles: a.refreshHostsFiles,
		Reset: a.metrics.Reset,
		Trace: func(ctx context.Context, decode func(any) error) (any, error) {
			var request ways.TraceRequest
			if err := decode(&request); err != nil {
				return nil, err
			}
			return a.trace(ctx, request)
		},
		NotFound: ways.ErrNoWay,
	}
}

// trace tells the path a connection to request takes along the routes, by the configuration applied last.
func (a *Engine) trace(ctx context.Context, request ways.TraceRequest) (ways.RouteTrace, error) {
	conf := a.applied.Load()
	if conf == nil {
		conf = &config.Config{}
	}
	return ways.Trace(ctx, conf.Ways, request, func(routes []config.Route) ([]config.Route, error) { return sections.ResolveRoutes(conf, routes) }, a.env())
}
