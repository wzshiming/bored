package ways

import "github.com/wzshiming/bored/config"

// TreeHop is a hop of the tree that a way and the ways of its routes make.
type TreeHop struct {
	config.Hop
	// Parent is the index, in the tree, of the hop this one is dialed through, -1 for this machine.
	Parent int
}

// Tree lists the hops of a resolved way and of its routes: those of Hops first, in their order, then those of each
// route in its order, each followed by those of its own routes. The index of a hop there names it, see package metrics.
func Tree(w config.Way) []TreeHop { return appendTree(nil, -1, w.Hops, w.Routes) }

// appendTree adds to tree hops, dialed through the hop at through, and those of routes after them.
func appendTree(tree []TreeHop, through int, hops []config.Hop, routes []config.Route) []TreeHop {
	first := len(tree)
	for index, hop := range hops {
		parent := first + index + 1
		if index == len(hops)-1 {
			parent = through
		}
		tree = append(tree, TreeHop{Hop: hop, Parent: parent})
	}
	if len(hops) != 0 {
		through = first
	}
	for _, r := range routes {
		from := through
		if r.ForwardWay != "" {
			from = -1
		}
		tree = appendTree(tree, from, r.Hops, r.Routes)
	}
	return tree
}

// Resolvers are the names of the resolvers w, which is resolved, and the ways its routes name resolve by, some of them more
// than once.
func Resolvers(w config.Way) []string {
	var names []string
	if w.DNS != "" {
		names = append(names, w.DNS)
	}
	for _, r := range w.Routes {
		names = append(names, Resolvers(config.Way{Routes: r.Routes, DNS: r.DNS})...)
	}
	return names
}
