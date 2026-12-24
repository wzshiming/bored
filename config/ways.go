package config

// Way is a way out: the servers the connections go through one after another, and the routes that send some of them on
// another way. The proxies, the forwards, the TUN, TPROXY, the resolvers of the DNS, the downloads and the routes of
// other ways name it, as their forward_way. The proxies and the forwards may also listen at the far end of one, their
// listen_way, which goes by the hops alone.
type Way struct {
	// Name is what forward_way and listen_way name it by.
	Name string `yaml:"name" json:"name"`
	// Hops are the servers gone through, the nearest to the destination first: the last is dialled from this machine.
	// Without any the connections leave from this machine, unless Routes send them on.
	Hops []Hop `yaml:"hops,omitempty" json:"hops,omitempty"`
	// Routes fork the way after Hops, see Route.
	Routes []Route `yaml:"routes,omitempty" json:"routes,omitempty"`
	// DNS, unless empty, names the resolver of dns.resolvers that resolves the domain of every target dialled through
	// the way to the addresses then dialled in its place: the routes match a connection by its domain first, and the
	// hops they send it through are asked for the addresses. A target no_proxy, or a route of action direct, lets
	// through is dialled as it is. Empty leaves the domains to the last server gone through.
	DNS string `yaml:"dns,omitempty" json:"dns,omitempty"`
}

// ItemName is the name of w.
func (w Way) ItemName() string { return w.Name }
