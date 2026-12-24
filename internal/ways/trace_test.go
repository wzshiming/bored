package ways

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
)

// TestTrace checks that a connection is traced along routes that are not those of a way, by the lists and the
// locations there are: the route it matches at each fork, to where none does, with what was asked of it.
func TestTrace(test *testing.T) {
	trace := tracer(test, []config.Way{testutil.Named("auto", routeWay())})
	routes := []config.Route{
		{Match: routeMatch("domain", "ads.example"), Action: config.ActionReject},
		{Match: routeMatch("geoip", "private"), Action: config.ActionDirect},
		{Match: config.Match{Not: config.Matches{routeMatch("list", "cn")}}, Routes: []config.Route{
			{Match: routeMatch("port", "22"), Action: config.ActionReject},
			{Match: routeMatch("network", "udp")},
			{Match: routeMatch("protocol", "http")},
		}},
	}
	for _, tt := range []struct {
		network, address, protocol string
		want                       RouteTrace
	}{
		{"", "ads.example", "", RouteTrace{Path: []int{0}, Network: "tcp", Domain: "ads.example", Port: 443}},
		{"tcp", " 192.168.1.9:8080 ", "", RouteTrace{Path: []int{1}, Network: "tcp", Address: "192.168.1.9", Port: 8080, Locations: []RouteLocation{{Private: true}}}},
		{"tcp", "Example.org:22", "", RouteTrace{Path: []int{2, 0}, Network: "tcp", Domain: "example.org", Port: 22}},
		{"udp", "example.org", "", RouteTrace{Path: []int{2, 1}, Network: "udp", Domain: "example.org", Port: 443}},
		{"tcp", "example.org", "", RouteTrace{Path: []int{2}, Network: "tcp", Domain: "example.org", Port: 443}},
		{"tcp", "www.cn.example", "", RouteTrace{Path: []int{}, Network: "tcp", Domain: "www.cn.example", Port: 443}},
		{"tcp", "2001:db8::1", "", RouteTrace{Path: []int{2}, Network: "tcp", Address: "2001:db8::1", Port: 443}},
		// As though sniffing told the protocol, whose port it takes without one.
		{"", "example.org", "http", RouteTrace{Path: []int{2, 2}, Network: "tcp", Protocol: "http", Domain: "example.org", Port: 80}},
		{"", "example.org:8080", "http", RouteTrace{Path: []int{2, 2}, Network: "tcp", Protocol: "http", Domain: "example.org", Port: 8080}},
		{"", "example.org", "ssh", RouteTrace{Path: []int{2, 0}, Network: "tcp", Protocol: "ssh", Domain: "example.org", Port: 22}},
		{"", "example.org", "quic", RouteTrace{Path: []int{2, 1}, Network: "udp", Protocol: "quic", Domain: "example.org", Port: 443}},
	} {
		got, err := trace(TraceRequest{Routes: routes, Network: tt.network, Address: tt.address, Protocol: tt.protocol})
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			test.Errorf("Trace(%q, %q, %q) = %+v, %v, want %+v", tt.network, tt.address, tt.protocol, got, err, tt.want)
		}
	}
	if got, err := trace(TraceRequest{Network: "tcp", Address: "example.org"}); err != nil || len(got.Path) != 0 {
		test.Errorf("Trace without routes = %+v, %v, want no path", got, err)
	}
	for _, tt := range []struct {
		routes           []config.Route
		network, address string
		want             string
	}{
		{routes, "tcp", " ", "address is empty"},
		{routes, "icmp", "example.org", `network "icmp" is neither tcp nor udp`},
		{[]config.Route{{Match: routeMatch("geoip", "china")}}, "tcp", "example.org", `routes[0].match.geoip: "china" is no country code`},
		{routes, "tcp", "example.org#gopher", `protocol "gopher" is none of`},
		{routes, "tcp", "example.org#quic", "protocol quic is not carried over tcp"},
		{routes, "udp", "example.org#tls", "protocol tls is not carried over udp"},
	} {
		address, protocol, _ := strings.Cut(tt.address, "#")
		if _, err := trace(TraceRequest{Routes: tt.routes, Network: tt.network, Address: address, Protocol: protocol}); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			test.Errorf("Trace(%q, %q) = %v, want an error starting with %q", tt.network, tt.address, err, tt.want)
		}
	}
}

// TestTraceOfAWay checks that a connection is traced along the routes of the way a request names, as along the same
// routes given without one, and that a request is refused that names none there is, or gives routes too.
func TestTraceOfAWay(test *testing.T) {
	routes := value.Get(namedWays(), "auto").Routes
	trace := tracer(test, namedWays())
	for _, tt := range []struct {
		way, address, protocol string
		want                   []int
	}{
		// On along the routes of the way a route names, at the fork and after the hops of another route.
		{"auto", "www.office.example", "http", []int{0, 0}},
		{"auto", "www.office.example", "", []int{0}},
		{"auto", "www.deep.example", "http", []int{1, 0, 0}},
		{"auto", "www.deep.example", "ssh", []int{1, 0}},
		{"auto", "example.com", "http", []int{}},
		{"office", "example.com", "http", []int{0}},
		{"office", "example.com", "", []int{}},
	} {
		requests := []TraceRequest{{Way: tt.way, Address: tt.address, Protocol: tt.protocol}}
		if tt.way == "auto" {
			requests = append(requests, TraceRequest{Routes: routes, Address: tt.address, Protocol: tt.protocol})
		}
		for _, request := range requests {
			if got, err := trace(request); err != nil || !slices.Equal(got.Path, tt.want) || got.Path == nil || got.Domain != tt.address {
				test.Errorf("Trace(%+v) = %+v, %v, want the path %v", request, got, err, tt.want)
			}
		}
	}
	if _, err := trace(TraceRequest{Way: "none", Address: "example.com"}); !errors.Is(err, ErrNoWay) {
		test.Errorf("Trace of no way = %v, want ErrNoWay", err)
	}
	for want, request := range map[string]TraceRequest{
		"give a way or routes, only one of them":          {Way: "auto", Routes: routes, Address: "example.com"},
		`routes[0].forward_way "none" is not one of ways`: {Routes: []config.Route{{ForwardWay: "none"}}, Address: "example.com"},
		`routes[0].match.list "none" is not one of l`:     {Routes: []config.Route{{Match: routeMatch("list", "none")}}, Address: "example.com"},
	} {
		if _, err := trace(request); err == nil || errors.Is(err, ErrNoWay) || !strings.HasPrefix(err.Error(), want) {
			test.Errorf("Trace(%+v) = %v, want an error starting with %q", request, err, want)
		}
	}
	// Before a config is applied there is no way, and routes that name none are traced all the same.
	idle := tracer(test, nil)
	if _, err := idle(TraceRequest{Way: "auto", Address: "example.com"}); !errors.Is(err, ErrNoWay) {
		test.Errorf("Trace of a way before a config is applied = %v, want ErrNoWay", err)
	}
	if got, err := idle(TraceRequest{Routes: []config.Route{{Action: config.ActionReject}}, Address: "example.com"}); err != nil || !slices.Equal(got.Path, []int{0}) {
		test.Errorf("Trace of routes before a config is applied = %+v, %v, want the path [0]", got, err)
	}
}

// tracer traces along ways, once checked and resolved, or along routes that may name them.
func tracer(test *testing.T, ways []config.Way) func(TraceRequest) (RouteTrace, error) {
	test.Helper()
	ways = resolvedWays(test, ways)
	names := Names{
		Server: func(string) bool { return false },
		List:   func(name string) bool { return name == "cn" },
	}
	return func(request TraceRequest) (RouteTrace, error) {
		return Trace(test.Context(), ways, request, func(routes []config.Route) ([]config.Route, error) {
			return ResolveRoutes(ways, routes, names, sameHops)
		}, testEnv(test))
	}
}
