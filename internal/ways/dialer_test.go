package ways

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/dns/resolver"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/handler/udp"
)

// TestRoutesDecideThePathOfEachDial checks that the dialer of a proxy sends each connection along the path the routes
// give it through the tree of its way: nowhere, from this machine, out after the hops before a fork, as the
// connections no route matches, or on through the hops of a route, and of a route after it.
func TestRoutesDecideThePathOfEachDial(test *testing.T) {
	envShuntSetenv(test, "", "")
	recorder := &routeBase{}
	opts := testOptions(test, value.Get(resolvedWays(test, []config.Way{testutil.Named("auto", routeWay())}), "auto"), "auto", recorder)
	opts.NoProxy = hostmatcher.NewMatcher([]string{"nas.lan"})
	dialer := newPathDialer(test, opts)
	// The ctx of a captured flow that was sniffed: HTTP, to a domain of no route.
	sniffed := sniffedContext(test, "sniffed.example")
	for _, scenario := range []struct {
		name   string
		ctx    context.Context
		target string
		// want is the path of the connection; empty for one that is refused.
		want string
		// exit is the hop it leaves from, by its index in the tree, and path those it crosses, from that one back, nil for one
		// that no_proxy lets through, of which nothing is told.
		exit string
		path []int
	}{
		{"no route", nil, "example.com:443", "gate.hop:1 > example.com:443", "http://gate.hop:1", []int{0}},
		{"reject", nil, "x.ads.example:443", "", "", nil},
		{"out after the hops before the fork, before the route it is an exception of", nil, "keep.cn.example:443", "gate.hop:1 > keep.cn.example:443", "http://gate.hop:1", []int{0}},
		{"a domain of a list", nil, "www.cn.example:443", "www.cn.example:443", "", []int{}},
		{"an address of a list", nil, "203.0.113.9:443", "203.0.113.9:443", "", []int{}},
		{"a private address", nil, "10.1.2.3:80", "10.1.2.3:80", "", []int{}},
		{"on through the hops of a route", nil, "www.jp.example:443", "gate.hop:1 > jp.hop:2 > www.jp.example:443", "http://jp.hop:2", []int{1, 0}},
		{"refused by a route after those hops", nil, "www.jp.example:22", "", "", nil},
		{"on through the hops of a route after those hops", nil, "a.osaka.jp.example:443", "gate.hop:1 > jp.hop:2 > osaka.hop:3 > osaka-exit.hop:4 > a.osaka.jp.example:443", "http://osaka-exit.hop:4", []int{2, 3, 1, 0}},
		{"no_proxy before the routes", nil, "nas.lan:22", "nas.lan:22", "", nil},
		// A proxy listener sniffs nothing: its connections have no protocol, and an address no domain.
		{"nothing sniffed", nil, "192.0.2.1:80", "gate.hop:1 > 192.0.2.1:80", "http://gate.hop:1", []int{0}},
		{"a domain sniffed", netflow.WithDomain(context.Background(), "ads.example"), "192.0.2.1:80", "", "", nil},
		{"a protocol sniffed", sniffed, "192.0.2.1:80", "gate.hop:1 > jp.hop:2 > 192.0.2.1:80", "http://jp.hop:2", []int{4, 0}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			before := len(recorder.recorded())
			parent := scenario.ctx
			if parent == nil {
				parent = context.Background()
			}
			ctx, cancel := context.WithTimeout(parent, testWait)
			defer cancel()
			conn, told, err := dialer.dial(ctx, scenario.target)
			dials := recorder.recorded()[before:]
			if scenario.want == "" {
				if !errors.Is(err, syscall.ECONNREFUSED) || len(dials) != 0 {
					test.Fatalf("dial = %v after the dials %q, want it refused without any", err, dials)
				}
				return
			}
			if err != nil {
				test.Fatal(err)
			}
			defer conn.Close()
			if !slices.Equal(dials, []string{scenario.want}) {
				test.Fatalf("dials = %q, want %q alone", dials, scenario.want)
			}
			if told.told != (scenario.path != nil) {
				test.Fatalf("told where the connection leaves from = %v, want %v", told.told, !told.told)
			}
			if !told.told {
				return
			}
			// What the dial tells is the same path: the hop the connection leaves from, and those before it.
			if path := dialer.path(told); told.urls[told.exit] != scenario.exit || !slices.Equal(path, scenario.path) {
				test.Fatalf("the connection leaves from %q by the hops %v, want from %q by %v", told.urls[told.exit], path, scenario.exit, scenario.path)
			}
		})
	}
	// Every hop of the tree is one of the way, dialed through the one before it on its path, and counted on its own:
	// the two routes through jp.hop have a hop each.
	var parents []int
	for _, hop := range dialer.tree {
		parents = append(parents, hop.Parent)
	}
	if !slices.Equal(parents, []int{-1, 0, 3, 1, 0}) || !slices.Equal(dialer.dials, []int{6, 2, 1, 1, 1}) {
		test.Fatalf("the hops are dialed through %v, %v times, want through [-1 0 3 1 0], [6 2 1 1 1] times", parents, dialer.dials)
	}
}

// TestRoutesGoOnByAWay checks that a route that names a way sends its connections on as that way takes its own: through
// its hops and its routes, from this machine whatever hops come before the fork; and that they count in the hops and the
// routes of what dials them.
func TestRoutesGoOnByAWay(test *testing.T) {
	envShuntSetenv(test, "", "")
	recorder := &routeBase{}
	dialer := newPathDialer(test, testOptions(test, value.Get(resolvedWays(test, namedWays()), "auto"), "auto", recorder))
	for _, scenario := range []struct {
		name   string
		ctx    context.Context
		target string
		want   string
		// exit is the hop it leaves from, and path those it crosses, by their index in the tree.
		exit string
		path []int
	}{
		{"no route", context.Background(), "example.com:443", "gate.hop:1 > example.com:443", "http://gate.hop:1", []int{0}},
		{"by the way at the fork", context.Background(), "a.office.example:443", "office.hop:5 > a.office.example:443", "http://office.hop:5", []int{1}},
		{"by the way after the hop of a route", context.Background(), "x.deep.example:443", "office.hop:5 > x.deep.example:443", "http://office.hop:5", []int{3}},
		{"on along the routes of that way", sniffedContext(test, "b.office.example"), "192.0.2.1:80", "192.0.2.1:80", "", []int{}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			before := len(recorder.recorded())
			ctx, cancel := context.WithTimeout(scenario.ctx, testWait)
			defer cancel()
			conn, told, err := dialer.dial(ctx, scenario.target)
			if err != nil {
				test.Fatal(err)
			}
			defer conn.Close()
			if dials := recorder.recorded()[before:]; !slices.Equal(dials, []string{scenario.want}) {
				test.Fatalf("dials = %q, want %q alone", dials, scenario.want)
			}
			if path := dialer.path(told); !told.told || told.urls[told.exit] != scenario.exit || !slices.Equal(path, scenario.path) {
				test.Fatalf("the connection leaves from %q by the hops %v, want from %q by %v", told.urls[told.exit], path, scenario.exit, scenario.path)
			}
		})
	}
	// The hops of the way named are in the tree once for each route that names it, dialed from this machine.
	var hops []string
	for i, hop := range dialer.tree {
		hops = append(hops, fmt.Sprintf("%s through %d, %d dials", hop.Hop[0], hop.Parent, dialer.dials[i]))
	}
	if want := []string{
		"http://gate.hop:1 through -1, 1 dials", "http://office.hop:5 through -1, 1 dials",
		"http://jp.hop:2 through 0, 0 dials", "http://office.hop:5 through -1, 1 dials",
	}; !slices.Equal(hops, want) {
		test.Errorf("hops of auto = %q, want %q", hops, want)
	}
	// Each connection tells every route it took, those of the way named among them, and where it matched none of a fork.
	if want := map[string]int{"*": 1, "0.*": 1, "1.0.*": 1, "0.0": 1}; !maps.Equal(dialer.routes, want) {
		test.Errorf("routes of auto = %v, want %v", dialer.routes, want)
	}
}

// TestRoutesGoOnByTheDNSOfAWay checks that a connection a route sends on by a way has its domain resolved by the resolver
// of that way, and one that stays on its own way by that of its own, none here.
func TestRoutesGoOnByTheDNSOfAWay(test *testing.T) {
	envShuntSetenv(test, "", "")
	ways := namedWays()
	office := value.Get(ways, "office")
	office.DNS = "office"
	testutil.Put(&ways, "office", office)
	recorder := &routeBase{}
	opts := testOptions(test, value.Get(resolvedWays(test, ways), "auto"), "auto", recorder)
	table := hosts.New([]hosts.Entry{
		{Domain: "a.office.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.80")}},
		{Domain: "x.deep.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.81")}},
		{Domain: "example.com", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.82")}},
	})
	opts.Resolve = func(ctx context.Context, name, way string, through bridge.Dialer) (*resolver.Resolver, bool, error) {
		if name != "office" || way != "office" {
			test.Errorf("asked for the resolver %q of the way %q, want that of office", name, way)
		}
		return resolver.New(ctx, resolver.Options{Dialer: through, Servers: []dns.Upstream{{Network: "tcp", Address: "192.0.2.53:53"}}, Hosts: func() hosts.Source { return table }}), false, nil
	}
	dialer, err := NewDialer(context.Background(), opts)
	if err != nil {
		test.Fatal(err)
	}
	for _, target := range []string{"a.office.example:443", "x.deep.example:443", "example.com:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), testWait)
		conn, err := dialer.DialContext(ctx, "tcp", target)
		cancel()
		if err != nil {
			test.Fatalf("dial of %s: %v", target, err)
		}
		conn.Close()
	}
	want := []string{"office.hop:5 > 192.0.2.80:443", "office.hop:5 > 192.0.2.81:443", "gate.hop:1 > example.com:443"}
	if got := recorder.recorded(); !slices.Equal(got, want) {
		test.Fatalf("dials = %q, want %q", got, want)
	}
}

// TestRoutesDecideThePathOfAForward checks that the routes of its way decide where the target of a forward is dialled
// from, by what its client sends too, while neither the no_proxy list nor NO_PROXY takes it off its way.
func TestRoutesDecideThePathOfAForward(test *testing.T) {
	envShuntSetenv(test, "nas.lan", "")
	for _, scenario := range []struct {
		name   string
		to     config.Address
		client string
		want   string
	}{
		{"no route, whatever no_proxy says", "nas.lan:443", "", "gate.hop:1 > nas.lan:443"},
		{"a domain of a list", "www.cn.example:443", "", "www.cn.example:443"},
		{"a private address", "10.1.2.3:443", "", "10.1.2.3:443"},
		{"on through the hops of a route", "www.jp.example:443", "", "gate.hop:1 > jp.hop:2 > www.jp.example:443"},
		{"refused", "ads.example:443", "", ""},
		{"a protocol sniffed", "192.0.2.1:80", "named.example", "gate.hop:1 > jp.hop:2 > 192.0.2.1:80"},
		{"a domain sniffed", "192.0.2.1:80", "x.ads.example", ""},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			recorder := &routeBase{}
			// A forward has neither the no_proxy list nor the shunts of the environment.
			opts := testOptions(test, value.Get(resolvedWays(test, []config.Way{testutil.Named("auto", routeWay())}), "auto"), "auto", recorder)
			opts.EnvShunts = false
			dialer, err := NewDialer(context.Background(), opts)
			if err != nil {
				test.Fatal(err)
			}
			parent := context.Background()
			if scenario.client != "" {
				parent = sniffedContext(test, scenario.client)
			}
			ctx, cancel := context.WithTimeout(parent, testWait)
			defer cancel()
			conn, err := dialer.DialContext(ctx, "tcp", scenario.to.String())
			if conn != nil {
				defer conn.Close()
			}
			if scenario.want == "" {
				if dials := recorder.recorded(); !errors.Is(err, syscall.ECONNREFUSED) || len(dials) != 0 {
					test.Fatalf("dial = %v after the dials %q, want it refused without any", err, dials)
				}
				return
			}
			if dials := recorder.recorded(); err != nil || !slices.Equal(dials, []string{scenario.want}) {
				test.Fatalf("dial = %v after the dials %q, want %q alone", err, dials, scenario.want)
			}
		})
	}
}

// TestRoutesDecideEachDestinationOfAUDPSession checks that the routes of a way decide each destination of one UDP
// session that dials each of them on its own.
func TestRoutesDecideEachDestinationOfAUDPSession(test *testing.T) {
	envShuntSetenv(test, "", "")
	allowed, refused := testutil.UDPEcho(test), testutil.UDPEcho(test)
	way := config.Way{Routes: []config.Route{
		{Match: config.Match{Kinds: map[string][]string{"network": {"udp"}, "port": {strconv.Itoa(refused.Port)}}}, Action: config.ActionReject},
	}}
	type dialled struct{ network, address, client string }
	var mu sync.Mutex
	var dials []dialled
	base := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dials = append(dials, dialled{network, address, netflow.ClientAddr(ctx).String()})
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	dialer, err := NewDialer(context.Background(), testOptions(test, way, "auto", base))
	if err != nil {
		test.Fatal(err)
	}
	client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000}
	conn, err := udp.Proxied(dialer, udp.ProxiedOptions{Symmetric: true}).ListenPacket(netflow.WithClientAddr(context.Background(), client), "udp4", ":0")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	// The datagram to the rejected destination is lost, as one a firewall drops: only the other has an echo.
	conn.WriteTo([]byte("refused"), refused)
	if _, err := conn.WriteTo([]byte("allowed"), allowed); err != nil {
		test.Fatal(err)
	}
	timeout := time.AfterFunc(testWait, func() { conn.Close() })
	defer timeout.Stop()
	buf := make([]byte, 64)
	n, source, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "allowed" || source.String() != allowed.String() {
		test.Fatalf("echo = %q from %v, %v, want that of %s", buf[:n], source, err, allowed)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []dialled{{"udp", allowed.String(), client.String()}}; !slices.Equal(dials, want) {
		test.Fatalf("base dials %+v, want the dial %+v alone", dials, want)
	}
}

// TestRoutesComeBeforeTheDNSOfAWay has a way that names a resolver and forks match a connection by its domain first,
// whatever address the resolver has of it, and only then resolve the domain of what leaves through the way: a domain a
// route refuses is refused, one a route sends out from this machine is dialled as it is, which the resolver has no
// address of, and the rest is dialled at the address the resolver answers, or not at all without one. The queries leave
// where the connections do.
func TestRoutesComeBeforeTheDNSOfAWay(test *testing.T) {
	envShuntSetenv(test, "", "")
	address := netip.MustParseAddr("192.0.2.80")
	server := testutil.DNSZone(test, map[string][]netip.Addr{"app.bored.test": {address}, "refused.bored.test": {address}})
	var mu sync.Mutex
	var dials []string
	base := dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dials = append(dials, address)
		mu.Unlock()
		if address == server.TCP.String() {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
		conn, _ := net.Pipe()
		return conn, nil
	})
	way := config.Way{DNS: "local", Routes: []config.Route{
		{Match: routeMatch("domain", "refused.bored.test"), Action: config.ActionReject},
		{Match: routeMatch("domain", "localhost"), Action: config.ActionDirect},
	}}
	opts := testOptions(test, way, "routed", base)
	var exits []int
	opts.OnExit = func(_ context.Context, hop int) {
		mu.Lock()
		defer mu.Unlock()
		exits = append(exits, hop)
	}
	opts.Resolve = func(ctx context.Context, _, _ string, through bridge.Dialer) (*resolver.Resolver, bool, error) {
		return resolver.New(ctx, resolver.Options{Dialer: through, Servers: []dns.Upstream{{Network: "tcp", Address: server.TCP.String()}}}), false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	dialer, err := NewDialer(ctx, opts)
	if err != nil {
		test.Fatal(err)
	}
	for _, scenario := range []struct {
		target string
		want   []string
		fails  bool
	}{
		{target: "refused.bored.test:80", fails: true},
		{target: "localhost:80", want: []string{"localhost:80"}},
		{target: "app.bored.test:80", want: []string{server.TCP.String(), "192.0.2.80:80"}},
		{target: "192.0.2.1:80", want: []string{"192.0.2.1:80"}},
	} {
		mu.Lock()
		dials = nil
		mu.Unlock()
		conn, err := dialer.DialContext(ctx, "tcp", scenario.target)
		if conn != nil {
			conn.Close()
		}
		mu.Lock()
		if (err != nil) != scenario.fails || !slices.Equal(dials, scenario.want) {
			test.Errorf("dial of %s = %v after the dials %q, want %q", scenario.target, err, dials, scenario.want)
		}
		mu.Unlock()
	}
	// A domain the resolver has no address of is not dialled as it is.
	if conn, err := dialer.DialContext(ctx, "tcp", "none.bored.test:80"); err == nil {
		conn.Close()
		test.Error("the way dialled a domain its resolver has no address of")
	}
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(dials, "none.bored.test:80") {
		test.Errorf("dials = %q, want none of the domain", dials)
	}
	if len(exits) == 0 || slices.ContainsFunc(exits, func(hop int) bool { return hop != -1 }) {
		test.Errorf("the dials and the queries leave from the hops %v, want from this machine alone", exits)
	}
}

// TestBranchesShareAResolver checks that the branches that leave by the same way take the resolver that does not ask
// through it, that each has its own when it does, and that a way whose resolver is none, or fails, dials its domains as
// they are, or is not built.
func TestBranchesShareAResolver(test *testing.T) {
	way := config.Way{Hops: routeHops("http://gate.hop:1"), DNS: "own", Routes: []config.Route{
		{Match: routeMatch("port", "1")},
		{Match: routeMatch("port", "2"), Hops: routeHops("http://jp.hop:2")},
		{Match: routeMatch("port", "3"), ForwardWay: "office", DNS: "other"},
		{Match: routeMatch("port", "4"), Action: config.ActionDirect},
	}}
	for _, shared := range []bool{true, false} {
		var asked []string
		opts := testOptions(test, way, "auto", &routeBase{})
		opts.Resolve = func(ctx context.Context, name, way string, through bridge.Dialer) (*resolver.Resolver, bool, error) {
			asked = append(asked, name+" of "+way)
			return resolver.New(ctx, resolver.Options{Dialer: through}), shared, nil
		}
		if _, err := NewDialer(test.Context(), opts); err != nil {
			test.Fatal(err)
		}
		want := []string{"own of auto", "own of auto", "own of auto", "other of office"}
		if shared {
			want = want[2:]
		}
		if !slices.Equal(asked, want) {
			test.Errorf("shared %v: asked for %q, want %q", shared, asked, want)
		}
	}
	recorder := &routeBase{}
	opts := testOptions(test, config.Way{DNS: "own"}, "auto", recorder)
	opts.Resolve = func(context.Context, string, string, bridge.Dialer) (*resolver.Resolver, bool, error) {
		return nil, false, nil
	}
	dialer, err := NewDialer(test.Context(), opts)
	if err != nil {
		test.Fatal(err)
	}
	conn, err := dialer.DialContext(test.Context(), "tcp", "example.com:443")
	if err != nil {
		test.Fatal(err)
	}
	conn.Close()
	if got := recorder.recorded(); !slices.Equal(got, []string{"example.com:443"}) {
		test.Errorf("dials without a resolver = %q, want the domain", got)
	}
	failure := errors.New("no way")
	opts.Resolve = func(context.Context, string, string, bridge.Dialer) (*resolver.Resolver, bool, error) {
		return nil, false, failure
	}
	if _, err := NewDialer(test.Context(), opts); !errors.Is(err, failure) {
		test.Errorf("a way whose resolver fails = %v, want %v", err, failure)
	}
}

// TestAChannelTakesThePlaceOfTheBase checks that the target of a forward that is a channel is dialled by it, and what a
// route lets through from this machine.
func TestAChannelTakesThePlaceOfTheBase(test *testing.T) {
	base, channel := &routeBase{}, &routeBase{}
	opts := testOptions(test, config.Way{Routes: []config.Route{{Match: routeMatch("port", "22"), Action: config.ActionDirect}}}, "auto", base)
	opts.Channel = channel
	dialer, err := NewDialer(test.Context(), opts)
	if err != nil {
		test.Fatal(err)
	}
	for _, target := range []string{"x.example:80", "y.example:22"} {
		conn, err := dialer.DialContext(test.Context(), "tcp", target)
		if err != nil {
			test.Fatal(err)
		}
		conn.Close()
	}
	if got, direct := channel.recorded(), base.recorded(); !slices.Equal(got, []string{"x.example:80"}) || !slices.Equal(direct, []string{"y.example:22"}) {
		test.Fatalf("the channel dialled %q and the base %q", got, direct)
	}
}
