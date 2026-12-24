package ways

import (
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheckRoutes covers the routes of a way, those after them and the ways they name.
func TestCheckRoutes(t *testing.T) {
	routed := func(lists []string, routes ...config.Route) settings {
		return settings{lists: lists, ways: []config.Way{{Name: "auto", Routes: routes}}}
	}
	hops := []config.Hop{{"socks5://jp.example:1080"}}
	checktest.Run(t, settings.check, []checktest.Case[settings]{
		{
			Name: "every_target",
			Value: routed([]string{"ads"},
				config.Route{Match: config.Match{Kinds: map[string][]string{"list": {"ads"}}}, Action: config.ActionReject},
				config.Route{Match: config.Match{Kinds: map[string][]string{"geoip": {"CN"}, "asn": {"AS4134"}}}, Action: config.ActionDirect},
				config.Route{Match: config.Match{Kinds: map[string][]string{"protocol": {"quic"}, "network": {"udp"}, "source": {"192.168.0.0/16"}}}, Hops: hops},
				config.Route{Match: config.Match{Kinds: map[string][]string{"ip": {"192.0.2.1"}, "domain": {"*.example.com"}, "port": {"1-1023"}}}},
				config.Route{Hops: hops, Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"list": {"ads"}}}, Action: config.ActionReject}, {Hops: hops}}},
			),
		},
		{
			Name:      "action_with_hops",
			Value:     routed(nil, config.Route{Action: config.ActionDirect}, config.Route{Hops: hops, Action: config.ActionDirect}),
			WantError: `ways[auto].routes[1].action "direct" ends the path: it takes no hops and no routes`,
		},
		{
			Name:      "action_with_routes",
			Value:     routed(nil, config.Route{Action: config.ActionReject, Routes: []config.Route{{Action: config.ActionDirect}}}),
			WantError: `ways[auto].routes[0].action "reject" ends the path: it takes no hops and no routes`,
		},
		{
			Name:      "way_with_action",
			Value:     routed(nil, config.Route{Action: config.ActionDirect, ForwardWay: "auto"}),
			WantError: `ways[auto].routes[0].forward_way "auto" ends the path: it takes no hops, no routes and no action`,
		},
		{
			Name:      "way_with_hops",
			Value:     routed(nil, config.Route{Hops: hops, ForwardWay: "auto"}),
			WantError: `ways[auto].routes[0].forward_way "auto" ends the path: it takes no hops, no routes and no action`,
		},
		{
			Name:      "way_unknown",
			Value:     routed(nil, config.Route{Routes: []config.Route{{ForwardWay: "gone"}}}),
			WantError: `ways[auto].routes[0].routes[0].forward_way "gone" is not one of ways`,
		},
		{
			Name:      "way_itself",
			Value:     routed(nil, config.Route{ForwardWay: "auto"}),
			WantError: "ways[auto].routes lead back round a loop of ways: auto → auto",
		},
		{
			Name:      "unknown_action",
			Value:     routed(nil, config.Route{Action: "drop"}),
			WantError: `ways[auto].routes[0].action "drop" is unknown`,
		},
		{
			Name:      "routes_of_a_route",
			Value:     routed(nil, config.Route{Hops: hops, Routes: []config.Route{{Hops: hops}, {Match: config.Match{Kinds: map[string][]string{"geoip": {"china"}}}}}}),
			WantError: `ways[auto].routes[0].routes[1].match.geoip: "china" is no country code of two letters, as cn, nor "private"`,
		},
		{
			Name:      "list_of_a_route_of_a_route",
			Value:     routed(nil, config.Route{Routes: []config.Route{{Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"list": {"cn"}}}}}}}}),
			WantError: `ways[auto].routes[0].routes[0].routes[0].match.list "cn" is not one of lists`,
		},
		{
			Name:      "unknown_kind",
			Value:     routed(nil, config.Route{Action: config.ActionDirect}, config.Route{Match: config.Match{Kinds: map[string][]string{"colour": {"red"}}}, Action: config.ActionDirect}),
			WantError: "ways[auto].routes[1].match.colour is not a kind of condition, which are [asn domain geoip ip list network port process protocol source]",
		},
		{
			Name:      "bad_value",
			Value:     routed(nil, config.Route{Match: config.Match{Kinds: map[string][]string{"geoip": {"china"}}}, Action: config.ActionDirect}),
			WantError: `ways[auto].routes[0].match.geoip: "china" is no country code of two letters, as cn, nor "private"`,
		},
		{
			Name:      "kind_without_values",
			Value:     routed(nil, config.Route{Match: config.Match{Kinds: map[string][]string{"port": {}}}, Action: config.ActionDirect}),
			WantError: "ways[auto].routes[0].match.port has no values",
		},
		{
			Name:      "list_not_defined",
			Value:     routed([]string{"ads"}, config.Route{Match: config.Match{Kinds: map[string][]string{"list": {"ads", "cn"}}}, Action: config.ActionDirect}),
			WantError: `ways[auto].routes[0].match.list "cn" is not one of lists`,
		},
		{
			Name:      "hops_of_a_route",
			Value:     routed(nil, config.Route{Hops: hops}, config.Route{Hops: []config.Hop{{}}}),
			WantError: "ways[auto].routes[1].hops[0] has no proxy URL and names no server",
		},
		{
			Name:      "way_with_routes",
			Value:     routed(nil, config.Route{ForwardWay: "auto", Routes: []config.Route{{}}}),
			WantError: `ways[auto].routes[0].forward_way "auto" ends the path: it takes no hops, no routes and no action`,
		},
		{
			Name: "way_of_a_route",
			Value: settings{ways: []config.Way{
				{Name: "auto", Routes: []config.Route{{Hops: hops, Routes: []config.Route{{ForwardWay: "office"}}}, {ForwardWay: "office"}}},
				{Name: "office", Hops: hops, Routes: []config.Route{{Action: config.ActionDirect}}},
			}},
		},
		{
			// A way named by two that one names is no loop.
			Name:  "way_diamond",
			Value: settings{ways: []config.Way{{Name: "a", Routes: []config.Route{{ForwardWay: "b"}, {ForwardWay: "c"}}}, {Name: "b", Routes: []config.Route{{ForwardWay: "d"}}}, {Name: "c", Routes: []config.Route{{ForwardWay: "d"}}}, {Name: "d"}}},
		},
		{
			Name: "way_loop",
			Value: settings{ways: []config.Way{
				{Name: "a", Routes: []config.Route{{ForwardWay: "b"}}},
				{Name: "b", Routes: []config.Route{{Hops: hops, Routes: []config.Route{{ForwardWay: "a"}}}}},
			}},
			WantError: "ways[a].routes lead back round a loop of ways: a → b → a",
		},
		{
			// A way that leads to a loop it is not of tells the loop alone.
			Name:      "way_to_a_loop",
			Value:     settings{ways: []config.Way{{Name: "a", Routes: []config.Route{{ForwardWay: "b"}}}, {Name: "b", Routes: []config.Route{{ForwardWay: "c"}}}, {Name: "c", Routes: []config.Route{{ForwardWay: "b"}}}}},
			WantError: "ways[a].routes lead back round a loop of ways: b → c → b",
		},
	})
}

// settings are ways and the names of the lists they may name.
type settings struct {
	lists []string
	ways  []config.Way
}

func (s settings) check() error {
	return Check(s.ways, Names{
		Server:   func(string) bool { return false },
		List:     func(name string) bool { return slices.Contains(s.lists, name) },
		Resolver: func(string, string) error { return nil },
	})
}
