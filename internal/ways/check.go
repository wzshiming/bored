package ways

import (
	"fmt"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/ways/route"
)

// Names are what the ways may name of the other sections of the configuration.
type Names struct {
	// Server and List tell whether there is a server, or a list, of the name.
	Server, List func(name string) bool
	// Resolver fails when a way, whose dns is named field, cannot resolve by the resolver of the name.
	Resolver func(field, name string) error
}

// maxRoutes bounds the routes of a way with those of the ways its routes name in their place: a few ways that name each
// other more than once would take more memory than there is.
const maxRoutes = 10000

// routedWays are the ways routes, and those after them, name.
func routedWays(routes []config.Route) []string {
	var names []string
	for _, r := range routes {
		if r.ForwardWay != "" {
			names = append(names, r.ForwardWay)
		}
		names = append(names, routedWays(r.Routes)...)
	}
	return names
}

// Check checks the section ways of the configuration: the names of the ways, their hops, their routes, none of which
// lead back to the way, and their resolvers.
func Check(ways []config.Way, names Names) error {
	if err := value.CheckNames("ways", ways, value.CheckName); err != nil {
		return err
	}
	hasWay := value.Has(ways)
	for _, way := range ways {
		field := value.Item("ways", way.Name)
		if err := value.CheckHops(field+".hops", way.Hops, names.Server); err != nil {
			return err
		}
		if err := checkFork(field+".routes", way.Routes, hasWay, names); err != nil {
			return err
		}
		if err := checkNoDNS(field+".routes", way.Routes); err != nil {
			return err
		}
		if way.DNS != "" {
			if err := names.Resolver(field+".dns", way.DNS); err != nil {
				return err
			}
		}
	}
	byName := value.Index(ways)
	for _, way := range ways {
		if loop := value.FindLoop(way.Name, func(name string) []string { return routedWays(byName[name].Routes) }); loop != nil {
			return config.Errorf("%s lead back round a loop of %s: %s", config.Term(value.Item("ways", way.Name)+".routes"), config.Term("ways"), strings.Join(loop, " → "))
		}
	}
	counts := map[string]int{}
	for _, way := range ways {
		if countRoutes(byName, way.Routes, counts) > maxRoutes {
			return config.Errorf("%s, with those of the %s they name, are more than %d", config.Term(value.Item("ways", way.Name)+".routes"), config.Term("ways"), maxRoutes)
		}
	}
	return nil
}

// checkNoDNS checks that no route, at any depth, has a dns: a file cannot give it one, but a program that composes the
// configuration can, and it would be lost.
func checkNoDNS(prefix string, routes []config.Route) error {
	for index, r := range routes {
		field := fmt.Sprintf("%s[%d]", prefix, index)
		if r.DNS != "" {
			return config.Errorf("%s %q is set, but only a way has a dns: name a way with it in forward_way", config.Term(field+".dns"), r.DNS)
		}
		if err := checkNoDNS(field+".routes", r.Routes); err != nil {
			return err
		}
	}
	return nil
}

// countRoutes counts routes once they are resolved by ways, up to a little over maxRoutes; counts holds those of the ways.
func countRoutes(ways map[string]config.Way, routes []config.Route, counts map[string]int) int {
	total := 0
	for _, r := range routes {
		after := 0
		if r.ForwardWay != "" {
			count, ok := counts[r.ForwardWay]
			if !ok {
				count = countRoutes(ways, ways[r.ForwardWay].Routes, counts)
				counts[r.ForwardWay] = count
			}
			after = count
		} else {
			after = countRoutes(ways, r.Routes, counts)
		}
		total = min(total+1+after, maxRoutes+1)
	}
	return total
}

// checkFork checks the routes of one fork, and those of the forks after them: each goes on through hops of its own,
// which may fork again, by another way, or has an action instead, and its conditions are of the kinds of package route,
// the lists they name ones there are.
func checkFork(prefix string, routes []config.Route, hasWay func(name string) bool, names Names) error {
	for index, r := range routes {
		field := fmt.Sprintf("%s[%d]", prefix, index)
		if r.Action != "" {
			if err := value.CheckEnum(field+".action", r.Action, config.ActionDirect, config.ActionReject); err != nil {
				return err
			}
			if len(r.Hops) != 0 || len(r.Routes) != 0 {
				return config.Errorf("%s %q ends the path: it takes no %s and no routes", config.Term(field+".action"), r.Action, config.Term("hops"))
			}
		}
		if r.ForwardWay != "" {
			if r.Action != "" || len(r.Hops) != 0 || len(r.Routes) != 0 {
				return config.Errorf("%s %q ends the path: it takes no %s, no routes and no action", config.Term(field+".forward_way"), r.ForwardWay, config.Term("hops"))
			}
			if err := value.CheckNamed(field+".forward_way", r.ForwardWay, "ways", hasWay); err != nil {
				return err
			}
		}
		if err := value.CheckHops(field+".hops", r.Hops, names.Server); err != nil {
			return err
		}
		var missing string
		exprOf(r.Match).Walk(func(expr route.Expr) {
			for _, name := range expr.Kinds[route.KindList] {
				if !names.List(name) && missing == "" && route.CheckListName(name) == nil {
					missing = name
				}
			}
		})
		if missing != "" {
			return config.Errorf("%s %q is not one of lists", config.Term(field+".match.list"), missing)
		}
	}
	if _, err := route.CompileExprs(Exprs(routes)); err != nil {
		return config.Errorf("%s%w", config.Term(prefix), err)
	}
	for index, r := range routes {
		if err := checkFork(fmt.Sprintf("%s[%d].routes", prefix, index), r.Routes, hasWay, names); err != nil {
			return err
		}
	}
	return nil
}
