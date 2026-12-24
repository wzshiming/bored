package config

// DNS is the section dns of the configuration: how domains are resolved. TUN and TPROXY answer the DNS queries they
// capture, over UDP and TCP to port 53, by the resolver their dns names, or else by Default; a way resolves the domains
// dialled through it by the one its dns names, if any. With no resolver for them, TUN and TPROXY ask the server each
// captured query was sent to, over TCP through their way.
type DNS struct {
	// Default names the resolver TUN and TPROXY answer by when their dns names none.
	Default string `yaml:"default,omitempty" json:"default,omitempty"`
	// Resolvers are the resolvers, each of its own name.
	Resolvers []Resolver `yaml:"resolvers,omitempty" json:"resolvers,omitempty"`
	// FakeIP has TUN and TPROXY answer the A and AAAA queries they capture with fake addresses, whose connections go
	// through the way to their domain, whichever resolver they answer by.
	FakeIP FakeIP `yaml:"fake_ip,omitempty" json:"fake_ip,omitempty,omitzero"`
}

// FakeIP has TUN and TPROXY answer the A and AAAA queries they capture with addresses of their own, one per
// domain, taken from Ranges, instead of asking a server: a connection to such an address goes through the way to the
// domain itself, which the far side of the way resolves, and is decided by the rules of the entry by that domain, as if
// sniffed, and by its port, network and source; a rule that names destination addresses alone matches none of them. A
// connection the rules let through goes to an address of the domain that the dns servers answer, from this machine.
//
// The queries of a domain of Filter, of a domain of a single label, of a domain no_proxy names and of the host of a hop
// are answered by the servers, as without FakeIP. Only the queries the entry captures get fake addresses:
// those of a TUN go to a server its routes take, such as a public one, and not to one of the LAN it lets through.
type FakeIP struct {
	// Enabled answers the queries with fake addresses; without it the other fields are kept, and unused.
	Enabled bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Ranges are the networks the fake addresses are taken from, at most one per family, as 198.19.0.0/16; empty means
	// those of Default. Each address holds the domain it was last given to until it is given to another, the one
	// not asked for or connected to the longest; the smaller range bounds how many domains hold one at once, 65534
	// at most. A family without a range answers its queries with no address, as one ip leaves out does.
	Ranges []string `yaml:"ranges,omitempty" json:"ranges,omitempty"`
	// Filter are the domains answered by the servers, in the syntax of the domains of the rules: example.com, the domain
	// alone, *.example.com, those under it, and "*" for any characters, dots included; empty means that of Default.
	Filter []string `yaml:"filter,omitempty" json:"filter,omitempty"`
}

// Resolver is a group of DNS servers, with the hosts that answer before them.
type Resolver struct {
	// Name is what dns.default, and the dns of a way, the TUN and TPROXY, name it by.
	Name string `yaml:"name" json:"name"`
	// Servers are the DNS servers every query is sent to, each udp://host[:port] or host[:port] for DNS over UDP,
	// tcp://host[:port] for DNS over TCP, or tls://host[:port][?sni=name] for DNS over TLS, its certificate verified
	// for the sni name or else the host; the port is 853 for TLS and 53 otherwise, and a UDP server is an IP. A query
	// goes to the first and on to the next when one cannot be reached, does not answer in time or answers SERVFAIL,
	// and a server that failed is asked after the others for 30 seconds. Without any, a captured query is asked of the
	// server it was sent to, over TCP, which the dial of a way has none of: no way names such a resolver.
	Servers []string `yaml:"servers,omitempty" json:"servers"`
	// ForwardWay names the way of ways that carries the queries to the servers; empty means the way that resolves by it, or
	// that of the TUN or TPROXY that answers by it. A server asked over UDP through a way needs one that carries UDP.
	ForwardWay string `yaml:"forward_way,omitempty" json:"forward_way,omitempty"`
	// Direct sends the queries to the servers from this machine rather than through a way; it is not set with ForwardWay.
	Direct bool `yaml:"direct,omitempty" json:"direct,omitempty"`
	// Idle is how long a query waits for its answer, and a captured DNS session for queries, before it ends; 0 means
	// 10s.
	Idle Duration `yaml:"idle,omitempty" json:"idle,omitempty,omitzero"`
	// Hosts maps domains to their addresses, each a list of IPv4 and IPv6 ones, as a hosts file does, answered before the servers: the A and AAAA queries
	// of such a domain are answered at once with its addresses of their family, or with no record when it has none,
	// and before fake IP, and the PTR query of such an address with the first domain, in order, it is an address of;
	// as a hosts file has it. A domain may be a pattern, in the syntax of the domains of the rules, as *.example.com for
	// those under example.com, with "*" for any characters, dots included: it maps the domains no domain of Hosts is,
	// the pattern with the most characters other than "*" first. A change takes effect at once, without restarting
	// what answers by the resolver.
	Hosts map[string][]string `yaml:"hosts,omitempty" json:"hosts,omitempty"`
	// HostsFiles are hosts files the resolver answers by as well, after Hosts, the first that maps a domain answering for
	// it: files of this machine, read at every reload, and downloads, as the blocklists published as hosts files,
	// which are kept and downloaded again as the sources of the lists are.
	HostsFiles []HostsFile `yaml:"hosts_files,omitempty" json:"hosts_files,omitempty"`
	// SystemHosts answers by the hosts file of the system as well, after Hosts and HostsFiles: /etc/hosts, or
	// drivers\etc\hosts under the System32 folder of Windows, read again when it changes.
	SystemHosts bool `yaml:"system_hosts,omitempty" json:"system_hosts,omitempty"`
}

// ItemName is the name of r.
func (r Resolver) ItemName() string { return r.Name }

// HostsFile is a hosts file of a resolver: a file or a URL, exactly one of the two, as a source of a list without a format.
type HostsFile struct {
	// File is the path of the file; a leading tilde is the home directory and a leading dot that of bored.Options.
	File string `yaml:"file,omitempty" json:"file,omitempty"`
	// URL is an http or https URL of the file, which is downloaded every Download.Interval into
	// a file of the runtime, as those of the lists are; until there is one it maps nothing.
	URL string `yaml:"url,omitempty" json:"url,omitempty"`
	// Download is how URL is downloaded; it is only set with URL.
	Download Download `yaml:"download,omitempty" json:"download,omitempty,omitzero"`
}
