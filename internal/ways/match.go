package ways

import (
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/ways/route"
)

// exprOf converts m for package route.
func exprOf(m config.Match) route.Expr {
	expr := route.Expr{Not: exprsOf(m.Not), And: exprsOf(m.And), Or: exprsOf(m.Or)}
	if len(m.Kinds) != 0 {
		expr.Kinds = make(route.Match, len(m.Kinds))
		for kind, values := range m.Kinds {
			expr.Kinds[kind] = values
		}
	}
	return expr
}

func exprsOf(m config.Matches) []route.Expr {
	if len(m) == 0 {
		return nil
	}
	exprs := make([]route.Expr, len(m))
	for i, match := range m {
		exprs[i] = exprOf(match)
	}
	return exprs
}

// Exprs are the conditions of routes as package route compiles them.
func Exprs(routes []config.Route) []route.Expr {
	exprs := make([]route.Expr, len(routes))
	for i, r := range routes {
		exprs[i] = exprOf(r.Match)
	}
	return exprs
}

// Locates tells whether the routes of w, at any depth, match by the databases of geoip: by an ASN, or by a country, which
// the addresses that are not public are matched by without them.
func Locates(w config.Way) bool { return located(w.Routes) }

func located(routes []config.Route) bool {
	return slices.ContainsFunc(routes, func(r config.Route) bool { return matchLocates(r.Match) || located(r.Routes) })
}

func matchLocates(m config.Match) bool {
	if len(m.Kinds[route.KindASN]) != 0 ||
		slices.ContainsFunc(m.Kinds[route.KindGeoIP], func(country string) bool { return country != route.Private }) {
		return true
	}
	return slices.ContainsFunc(m.Not, matchLocates) || slices.ContainsFunc(m.And, matchLocates) || slices.ContainsFunc(m.Or, matchLocates)
}
