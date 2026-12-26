package client

import (
	"time"

	"github.com/wzshiming/bored/config"
)

// Status is what the runtime does: every proxy and forward that is enabled, and the TUN and the TPROXY capture.
type Status struct {
	Rules []Rule `json:"rules"`
}

// The kinds of the rules, the values of Rule.Kind.
const (
	KindProxy   = "proxy"
	KindForward = "forward"
	KindTUN     = "tun"
	KindTPROXY  = "tproxy"
)

// Rule is the state of a proxy, a forward or a capture.
type Rule struct {
	// Name is that of the proxy or the forward, or tun or tproxy.
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Address is where a proxy or a forward listens.
	Address string `json:"address,omitempty"`
	// TUN is the interface of the TUN while it is up.
	TUN string `json:"tun,omitempty"`
	// TPROXY is the packet filter the TPROXY capture is by while it is up.
	TPROXY string `json:"tproxy,omitempty"`
	// Target is that of a forward.
	Target string `json:"target,omitempty"`
	// Remote tells that a server listens for it rather than the machine of the runtime.
	Remote  bool `json:"remote,omitempty"`
	Running bool `json:"running"`
	// Attempt counts the failures in a row to listen or to capture, and Error is the last.
	Attempt int    `json:"attempt,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Connection is an open connection, or a UDP session.
type Connection struct {
	// Rule is the name of what carries it: a proxy, a forward, tun or tproxy.
	Rule string `json:"rule"`
	ID   uint64 `json:"id"`
	// Network is the transport it was dialled over: tcp or udp.
	Network string `json:"network"`
	Client  string `json:"client,omitempty"`
	// Process is the process of the machine of the runtime it comes from, nil when that is not known.
	Process *Process `json:"process,omitempty"`
	Target  string   `json:"target"`
	// Host is the name a DNS reply through the TUN answered with the address of Target before it opened.
	Host string `json:"host,omitempty"`
	Via  string `json:"via"`
	Path []Hop  `json:"path"`
	// Route is the path of the routes of its way it took, nil where the way does not fork.
	Route   *string   `json:"route,omitempty"`
	Started time.Time `json:"started"`
	Stats   Stats     `json:"stats"`
}

// Process is a process of the machine of the runtime. Its Name may be empty when it could not be inspected.
type Process struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// Hop is a server a connection goes through, from the one it leaves from back to the one the runtime dials. Dialed is
// false when a connection that was there already is used, whose URL is inferred or unknown.
type Hop struct {
	Index  int    `json:"index"`
	URL    string `json:"url"`
	Dialed bool   `json:"dialed"`
}

// Stats is the traffic of a connection in bytes, and in bytes per second, and its dials. A time is zero when there was
// none.
type Stats struct {
	Up           int64     `json:"up"`
	Down         int64     `json:"down"`
	RateUp       int64     `json:"rate_up"`
	RateDown     int64     `json:"rate_down"`
	PeakRateUp   int64     `json:"peak_rate_up"`
	PeakRateDown int64     `json:"peak_rate_down"`
	Active       int64     `json:"active"`
	Total        int64     `json:"total"`
	Dials        int64     `json:"dials"`
	DialFailures int64     `json:"dial_failures"`
	LatencyMs    float64   `json:"latency_ms"`
	AvgLatencyMs float64   `json:"avg_latency_ms"`
	LastActive   time.Time `json:"last_active,omitzero"`
	LastUp       time.Time `json:"last_up,omitzero"`
	LastDown     time.Time `json:"last_down,omitzero"`
}

// TraceRequest is a connection to trace, along the routes of the way called Way or along Routes: only one of them is set.
type TraceRequest struct {
	Way    string         `json:"way,omitempty"`
	Routes []config.Route `json:"routes,omitempty"`
	// Address is the destination: a domain or an address, with or without a port.
	Address string `json:"address"`
	// Network is tcp or udp; empty means tcp, or udp for the protocol quic.
	Network string `json:"network,omitempty"`
	// Protocol is the protocol it is matched by, as though sniffing told it; empty for none.
	Protocol string `json:"protocol,omitempty"`
}

// Trace is the path a connection takes along the routes of a way.
type Trace struct {
	// Path are the indexes of the routes it matches, one for each fork it comes to. It ends where no route matches, or with
	// a route that forks no more.
	Path []int `json:"path"`
	// Network, Protocol, Domain, Address and Port are the connection as it was matched.
	Network  string `json:"network"`
	Protocol string `json:"protocol,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port"`
	// Addresses are those the domain resolved to on the machine of the runtime, when a route asked for them.
	Addresses []string `json:"addresses,omitempty"`
	// Locations are where the addresses are, when a route asked for it, in the order of Addresses or for Address.
	Locations []Location `json:"locations,omitempty"`
}

// Location is where an address is.
type Location struct {
	// Country is its ISO 3166-1 alpha-2 code, empty when unknown.
	Country string `json:"country,omitempty"`
	// ASN is the number of the autonomous system announcing it, 0 when unknown.
	ASN uint32 `json:"asn,omitempty"`
	// Private tells that the address is not routed on the Internet.
	Private bool `json:"private,omitempty"`
}

// LocateRequest is what to locate, at most 512 addresses.
type LocateRequest struct {
	// Addresses are IP addresses and host names, without a port.
	Addresses []string `json:"addresses"`
	// Resolve are the host names that may be resolved, on the machine of the runtime by queries that bypass its proxies.
	// The others are left out of the answer.
	Resolve []string `json:"resolve,omitempty"`
	// Names has the names of the IP addresses looked up in reverse DNS.
	Names bool `json:"names,omitempty"`
}

// The values of Located.Status.
const (
	// LocatedFound is that of an answer, whose fields are empty where nothing is known of the address.
	LocatedFound = "found"
	// LocatedPending is that of an address that is being looked up, as while the databases are downloaded.
	LocatedPending = "pending"
	// LocatedFailed is that of an address that could not be located, or a host name that could not be resolved.
	LocatedFailed = "failed"
)

// Located is what is known of an address, or of a host name.
type Located struct {
	Status string `json:"status"`
	// IP is the address that is located: for a host name the first public one it resolved to, or else the first.
	IP string `json:"ip,omitempty"`
	Location
	// Org is the organization of the autonomous system, empty when unknown.
	Org string `json:"org,omitempty"`
	// Resolved are the addresses a host name resolved to.
	Resolved []string `json:"resolved,omitempty"`
	// Names are those reverse DNS tells of an IP address, and NamesPending that it did not answer yet, whatever Status is.
	Names        []string `json:"names,omitempty"`
	NamesPending bool     `json:"names_pending,omitempty"`
	// Error is why the location, or a part of it, is missing.
	Error string `json:"error,omitempty"`
}

// The values of GeoIP.State.
const (
	// GeoIPDisabled tells that IP location is turned off: nothing is located.
	GeoIPDisabled = "disabled"
	// GeoIPIdle tells that no address was looked up yet.
	GeoIPIdle = "idle"
	// GeoIPLoading tells that the databases are being downloaded, or read for the first time.
	GeoIPLoading = "loading"
	// GeoIPReady tells that the last lookup read them.
	GeoIPReady = "ready"
	// GeoIPFailed tells that one could not be downloaded or read.
	GeoIPFailed = "failed"
)

// GeoIP is the state of the IP location databases.
type GeoIP struct {
	State string `json:"state"`
	// Error is why, for GeoIPFailed.
	Error string `json:"error,omitempty"`
}

// Server is a server a hop may name.
type Server struct {
	Name string `json:"name"`
	// Section is the section of the configuration it is of: servers or ssh_config.
	Section string `json:"section"`
}

// List is the state of a list, or of the hosts files of a resolver.
type List struct {
	Name string `json:"name"`
	// Entries is the number of entries it holds: its own and those read of its sources.
	Entries int `json:"entries"`
	// Sources are the states of its sources, in their order.
	Sources []Source `json:"sources,omitempty"`
}

// Source is the state of a source of a list.
type Source struct {
	// Entries is the number of entries read of it, Ignored that of those that tell nothing a connection is matched by, and
	// Skipped that of those that could not be read.
	Entries int `json:"entries"`
	Ignored int `json:"ignored,omitempty"`
	Skipped int `json:"skipped,omitempty"`
	// Format is the format it was read in.
	Format string `json:"format,omitempty"`
	// Updated is when its file was read, or downloaded when it is; zero before the first time.
	Updated time.Time `json:"updated,omitzero"`
	// Error is why the last read or download failed; the source holds what it held before.
	Error string `json:"error,omitempty"`
	// Loading tells that it is being downloaded, or is about to be.
	Loading bool `json:"loading,omitempty"`
}
