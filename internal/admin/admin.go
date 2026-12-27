package admin

import (
	"errors"
	"net/http"
	"sync"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/api"
)

// What is served goes by these in the log and the errors.
const (
	metricsName = "metrics"
	apiName     = "api"
)

// Site is what is served at one address.
type Site struct {
	at        config.Endpoint
	name, key string
	handler   func() http.Handler
}

// Sites are what conf tells to serve: the metrics and the API, which metrics and rest answer, as one where both have the
// same address, written alike.
func Sites(conf config.Admin, metrics, rest func() http.Handler) []Site {
	var sites []Site
	if conf.Metrics.IsEnabled() {
		sites = append(sites, Site{at: conf.Metrics, name: metricsName, key: metricsName, handler: metrics})
	}
	switch {
	case !conf.API.IsEnabled():
	case len(sites) != 0 && address(sites[0].at) == address(conf.API.Endpoint):
		sites[0] = Site{
			at: conf.Metrics, name: metricsName + " and " + apiName, key: metricsName + api.Key(conf.API),
			handler: func() http.Handler { return both(metrics(), rest()) },
		}
	default:
		sites = append(sites, Site{at: conf.API.Endpoint, name: apiName, key: api.Key(conf.API), handler: rest})
	}
	return sites
}

// both has metrics answer /metrics, and rest all else.
func both(metrics, rest http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			metrics.ServeHTTP(w, r)
			return
		}
		rest.ServeHTTP(w, r)
	})
}

// Servers serve sites, one Server for each address; the zero value serves none.
type Servers struct {
	// Dir is what the paths of unix sockets with a leading dot are below.
	Dir string

	mu      sync.Mutex
	at      map[string]*Server
	stopped bool
}

// Release stops serving at the addresses none of sites is at, for a rule or another site that takes one over.
func (s *Servers) Release(sites []Site) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := map[string]bool{}
	for _, site := range sites {
		kept[address(site.at)] = true
	}
	for at, server := range s.at {
		if !kept[at] {
			server.Stop()
			delete(s.at, at)
		}
	}
}

// Serve serves sites, after Release of them; an address that goes on goes on serving, with what is now at it.
func (s *Servers) Serve(sites []Site) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil
	}
	if s.at == nil {
		s.at = map[string]*Server{}
	}
	var errs []error
	for _, site := range sites {
		at := address(site.at)
		if s.at[at] == nil {
			s.at[at] = &Server{Dir: s.Dir}
		}
		errs = append(errs, s.at[at].Serve(site.name, site.at, site.key, site.handler))
	}
	return errors.Join(errs...)
}

// Stop stops serving for good.
func (s *Servers) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	for _, server := range s.at {
		server.Stop()
	}
	s.at = nil
}
