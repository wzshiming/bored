package ways

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/ways/route"
)

// TraceRequest is a connection to trace, along the routes of the way Way or along Routes, those of a way of none.
type TraceRequest struct {
	Way    string         `json:"way,omitempty"`
	Routes []config.Route `json:"routes,omitempty"`
	// Address is the destination: a domain or an address, with or without a port.
	Address string `json:"address"`
	// Network is tcp or udp; empty means tcp, or udp for the protocol quic.
	Network string `json:"network,omitempty"`
	// Protocol is the protocol the connection is matched by, as though sniffing told it; empty for none.
	Protocol string `json:"protocol,omitempty"`
}

// ErrNoWay is the error of a TraceRequest of a way there is none of.
var ErrNoWay = errors.New("no such way")

// RouteTrace is the path a connection takes along the routes of a way.
type RouteTrace struct {
	// Path are the indexes of the routes the connection matches, one for each fork it comes to: the first among the
	// routes of the way, the next among the routes after that one, those of the way it names if any, and so on. It ends where no
	// route matches, or with a route that forks no more.
	Path []int `json:"path"`
	// Network, Protocol, Domain, Address and Port are the connection as it was matched: tcp unless udp was asked for
	// or the protocol is quic, the protocol as though sniffing told it, empty for none, a destination given as a
	// domain or as an address, and the port given, or else that of the protocol: 80 for http, 22 for ssh, 1080 for
	// socks4 and socks5, 443 for the others and none.
	Network  string `json:"network"`
	Protocol string `json:"protocol,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port"`
	// Addresses are the addresses the domain resolved to on this machine, when a route asked for them.
	Addresses []string `json:"addresses,omitempty"`
	// Locations are where the addresses are, when a route asked for it, in the order of Addresses or for Address.
	Locations []RouteLocation `json:"locations,omitempty"`
}

// RouteLocation is where an address a route was matched by is.
type RouteLocation struct {
	// Country is its ISO 3166-1 alpha-2 code, empty when unknown.
	Country string `json:"country,omitempty"`
	// ASN is the number of the autonomous system announcing it, 0 when unknown.
	ASN uint32 `json:"asn,omitempty"`
	// Private tells that the address is not routed on the Internet.
	Private bool `json:"private,omitempty"`
}

// tracePort is the port of a traced connection whose address names none: that of its protocol, 443 for one of none
// of these.
func tracePort(protocol string) uint16 {
	switch protocol {
	case "http":
		return 80
	case "ssh":
		return 22
	case "socks4", "socks5":
		return 1080
	}
	return 443
}

// Trace tells the path a connection to request takes along the routes of the one of ways it names, or along the routes it
// gives, as resolve has them checked and resolved; ways are resolved, and env is that of Options. The connection is matched
// by the domain or the address given and by the protocol, as though sniffing told it; with no protocol, sniffing told none
// of them, and a route of a protocol matches it not.
func Trace(ctx context.Context, ways []config.Way, request TraceRequest, resolve func([]config.Route) ([]config.Route, error), env *route.Env) (RouteTrace, error) {
	way, ok := value.Find(ways, request.Way)
	routes := way.Routes
	if request.Way == "" {
		var err error
		if routes, err = resolve(request.Routes); err != nil {
			return RouteTrace{}, err
		}
	} else if len(request.Routes) != 0 {
		return RouteTrace{}, errors.New("give a way or routes, only one of them")
	} else if !ok {
		return RouteTrace{}, fmt.Errorf("%w: %q", ErrNoWay, request.Way)
	}
	root, err := forkOf(routes)
	if err != nil {
		return RouteTrace{}, err
	}
	network, address, protocol := request.Network, request.Address, request.Protocol
	address = strings.TrimSpace(address)
	if address == "" {
		return RouteTrace{}, errors.New("address is empty: give a domain or an address, with or without a port")
	}
	if protocol != "" && !slices.Contains(route.Protocols, protocol) {
		return RouteTrace{}, fmt.Errorf("protocol %q is none of %s", protocol, strings.Join(route.Protocols, ", "))
	}
	if network == "" {
		network = "tcp"
		if protocol == "quic" {
			network = "udp"
		}
	}
	r := route.NewRequest(network, address)
	if r.Network != "tcp" && r.Network != "udp" {
		return RouteTrace{}, fmt.Errorf("network %q is neither tcp nor udp", network)
	}
	if protocol == "quic" && r.Network != "udp" || protocol != "quic" && protocol != "" && protocol != "unknown" && r.Network != "tcp" {
		return RouteTrace{}, fmt.Errorf("protocol %s is not carried over %s", protocol, r.Network)
	}
	if r.Port == 0 {
		r.Port = tracePort(protocol)
	}
	r.Protocol, r.Sniffed = protocol, true
	ctx, cancel := context.WithTimeout(ctx, routeTimeout)
	defer cancel()
	_, taken, _ := root.follow(ctx, env, &r)
	trace := RouteTrace{Path: taken, Network: r.Network, Protocol: protocol, Domain: r.Domain, Port: int(r.Port)}
	if trace.Path == nil {
		trace.Path = []int{}
	}
	if r.Addr.IsValid() {
		trace.Address = r.Addr.String()
	}
	addrs, locations := r.Asked()
	if r.Domain != "" {
		for _, addr := range addrs {
			trace.Addresses = append(trace.Addresses, addr.String())
		}
	}
	for _, location := range locations {
		trace.Locations = append(trace.Locations, RouteLocation{Country: location.Country, ASN: location.ASN, Private: location.Private})
	}
	return trace, nil
}
