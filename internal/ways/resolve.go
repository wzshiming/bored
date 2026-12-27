package ways

import (
	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Resolve are ways, which Check checked, with their hops as resolveHops has them, and the routes that name a way with its
// hops, routes and dns in place of its name. ways are left as they are.
func Resolve(ways []config.Way, resolveHops func([]config.Hop) []config.Hop) []config.Way {
	byName, resolved := value.Index(ways), make(map[string]config.Way, len(ways))
	var resolve func(name string) config.Way
	resolve = func(name string) config.Way {
		way, ok := resolved[name]
		if !ok {
			way = byName[name]
			way.Hops = resolveHops(way.Hops)
			way.Routes = resolveRoutes(way.Routes, resolve, resolveHops)
			resolved[name] = way
		}
		return way
	}
	all := make([]config.Way, len(ways))
	for i, way := range ways {
		all[i] = resolve(way.Name)
	}
	return all
}

// ResolveRoutes checks routes, which are not of ways, and resolves them by ways, which Resolve resolved.
func ResolveRoutes(ways []config.Way, routes []config.Route, names Names, resolveHops func([]config.Hop) []config.Hop) ([]config.Route, error) {
	if err := checkFork("routes", routes, value.Has(ways), names); err != nil {
		return nil, err
	}
	byName := value.Index(ways)
	if countRoutes(byName, routes, map[string]int{}) > maxRoutes {
		return nil, config.Errorf("routes, with those of the %s they name, are more than %d", config.Term("ways"), maxRoutes)
	}
	return resolveRoutes(routes, func(name string) config.Way { return byName[name] }, resolveHops), nil
}

func resolveRoutes(routes []config.Route, way func(string) config.Way, resolveHops func([]config.Hop) []config.Hop) []config.Route {
	if len(routes) == 0 {
		return routes
	}
	resolved := make([]config.Route, len(routes))
	for i, r := range routes {
		if r.ForwardWay != "" {
			to := way(r.ForwardWay)
			r.Hops, r.Routes, r.DNS = to.Hops, to.Routes, to.DNS
		} else {
			r.Hops, r.Routes, r.DNS = resolveHops(r.Hops), resolveRoutes(r.Routes, way, resolveHops), ""
		}
		resolved[i] = r
	}
	return resolved
}
