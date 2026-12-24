package config

// Route is a branch of a fork of a way. A way forks after its hops, where its routes are tried in their order for each
// connection that came that far: the first that matches decides how the connection goes on, and a connection none
// matches leaves there, through the hops before the fork, as without routes. The hops of a route fork again by the
// routes of the route, and so on: a way is a tree, of which each connection takes one path.
//
//	ways:
//	- name: office
//	  hops:
//	  - ["socks5://gate.example:1080"]        # every connection passes it
//	  routes:
//	  - match: {geoip: [cn, private]}         # leaves after gate.example
//	  - match: {list: [gfw]}
//	    hops:
//	    - ["socks5://jp.example:1080"]        # gate.example, then jp.example
//	    routes:
//	    - {match: {protocol: [quic]}, action: reject}
//	  - match: {domain: ["*.lan"]}
//	    forward_way: home                     # as the way home, which starts from this machine
//	  - hops:
//	    - ["socks5://us.example:1080"]        # the rest: gate.example, then us.example
//
// no_proxy comes first for the proxies, the TUN and TPROXY: what it names leaves from this machine whatever the routes.
//
// The UDP of a way with routes is carried one destination at a time, as udp.nat symmetric does, for each to take its
// path; udp.mode direct and block keep deciding it all.
type Route struct {
	// Match is the conditions of the route, see Match; without any, every connection matches, as the last route may
	// to catch the rest.
	Match Match `yaml:"match,omitempty" json:"match,omitzero"`
	// Hops are those the connections go on through after those before the fork, written as those of a way: the first is
	// the nearest to the destination, and the last is dialed through the hops before the fork. Without hops the
	// connections leave where the fork is, unless Routes send them on.
	Hops []Hop `yaml:"hops,omitempty" json:"hops,omitempty"`
	// Routes fork the way again after Hops.
	Routes []Route `yaml:"routes,omitempty" json:"routes,omitempty"`
	// Action ends the path instead of Hops and Routes: direct dials the connections from this machine, whatever hops
	// come before the fork, and reject refuses them.
	Action string `yaml:"action,omitempty" json:"action,omitempty"`
	// ForwardWay ends the path instead of Hops, Routes and Action: the connections go on as the way of that name takes its
	// own, from this machine whatever hops come before the fork, as for direct. No way leads back to itself. The
	// runtime then has Hops and Routes hold those of that way.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
	// DNS is where the runtime keeps the dns of ForwardWay. It is no key of the configuration: leave it empty, as one that
	// has it is refused. A route takes the dns of a way by ForwardWay.
	DNS string `yaml:"-" json:"dns,omitempty"`
}

// Route actions, the values of Route.Action.
const (
	ActionDirect = "direct"
	ActionReject = "reject"
)
