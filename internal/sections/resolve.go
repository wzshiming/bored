package sections

import (
	"net/url"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/servers"
	"github.com/wzshiming/bored/internal/ways"
)

// Resolve checks conf, see Validate, and has the hops of its ways go through the URLs of the servers they name, those of
// the SSH config among them, which join Servers, and the routes that name a way have its hops, routes and dns, in place of
// the names: what runs them follows no name. A conf that is refused is left as it is, and one that is resolved is none to
// check or resolve again.
func Resolve(conf *config.Config) error {
	set, err := check(conf)
	if err != nil {
		return err
	}
	conf.Servers, conf.Ways = set.Servers(), ways.Resolve(conf.Ways, set.ResolveHops)
	return nil
}

// ResolveRoutes checks routes, which are not of c, and resolves them by c, which Resolve resolved.
func ResolveRoutes(c *config.Config, routes []config.Route) ([]config.Route, error) {
	set := servers.NewSet(c.Servers, nil)
	return ways.ResolveRoutes(c.Ways, routes, wayNames(c, set), set.ResolveHops)
}

// ProxyHosts lists the host names of the servers this machine may dial, those the hops of c go through, in lower case,
// in order, each once. IP addresses and hops that are not URLs are left out.
func ProxyHosts(c *config.Config) []string {
	var hosts []string
	add := func(hops []config.Hop) {
		for _, hop := range hops {
			for _, raw := range hop {
				u, err := url.Parse(raw)
				if err != nil || u.Hostname() == "" {
					continue
				}
				if host := strings.ToLower(u.Hostname()); geoip.ValidHost(host) {
					hosts = append(hosts, host)
				}
			}
		}
	}
	var routes func([]config.Route)
	routes = func(list []config.Route) {
		for _, r := range list {
			// The hops of a way a route names are those of the way.
			if r.ForwardWay == "" {
				add(r.Hops)
				routes(r.Routes)
			}
		}
	}
	for _, way := range c.Ways {
		add(way.Hops)
		routes(way.Routes)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
