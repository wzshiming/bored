package ways

import (
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
)

// TestWayTree checks the order the hops of a way and of its routes are listed in, which names them, and the hop each
// is dialed through.
func TestWayTree(t *testing.T) {
	way := config.Way{
		Hops: []config.Hop{{"exit"}, {"gate"}},
		Routes: []config.Route{
			{Action: config.ActionReject},
			{},
			{Hops: []config.Hop{{"jp-exit"}, {"jp-relay"}}, Routes: []config.Route{
				{Hops: []config.Hop{{"osaka"}}},
				{Routes: []config.Route{{Hops: []config.Hop{{"kyoto"}}}}},
			}},
			{Hops: []config.Hop{{"us"}}},
		},
	}
	type listed struct {
		url    string
		parent int
	}
	var got []listed
	for _, hop := range Tree(way) {
		got = append(got, listed{hop.Hop[0], hop.Parent})
	}
	want := []listed{{"exit", 1}, {"gate", -1}, {"jp-exit", 3}, {"jp-relay", 0}, {"osaka", 2}, {"kyoto", 2}, {"us", 0}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the hops of the tree = %v, want %v", got, want)
	}
	// Without hops of its own, the hops of its routes are dialed from this machine.
	way.Hops = nil
	if got := Tree(way); got[0].Hop[0] != "jp-exit" || got[1].Parent != -1 || got[4].Parent != -1 {
		t.Fatalf("the hops of a tree without hops before its fork = %+v", got)
	}
	// Neither are those of a way a route names dialed through the hops before the fork, nor are those of its routes
	// when it has no hops.
	named := config.Way{Hops: []config.Hop{{"gate"}}, Routes: []config.Route{{ForwardWay: "x", Routes: []config.Route{{Hops: []config.Hop{{"far"}}}}}}}
	if got := Tree(named); len(got) != 2 || got[1].Parent != -1 {
		t.Fatalf("the hops of a tree with a way without hops = %+v", got)
	}
	if got := Tree((config.Way{})); len(got) != 0 {
		t.Fatalf("the hops of an empty way = %+v", got)
	}
}

// TestWayResolvers checks that the resolvers of a way are its own and those of the ways its routes name, at any depth.
func TestWayResolvers(t *testing.T) {
	way := config.Way{DNS: "own", Routes: []config.Route{{ForwardWay: "a", DNS: "a"}, {Routes: []config.Route{{ForwardWay: "b", DNS: "b", Routes: []config.Route{{ForwardWay: "a", DNS: "a"}}}}}}}
	if got, want := Resolvers(way), []string{"own", "a", "b", "a"}; !slices.Equal(got, want) {
		t.Errorf("Resolvers = %q, want %q", got, want)
	}
}
