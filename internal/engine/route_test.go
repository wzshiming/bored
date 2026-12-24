package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/engine/outbound"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/sniff"
)

// routeMatch are conditions of one kind.
func routeMatch(kind string, values ...string) config.Match {
	return config.Match{Kinds: map[string][]string{kind: values}}
}

// routeHops are hops of one URL each.
func routeHops(urls ...string) []config.Hop {
	hops := make([]config.Hop, len(urls))
	for i, url := range urls {
		hops[i] = config.Hop{url}
	}
	return hops
}

// wayConf is a proxy called auto that goes out by a way of that name, way.
func wayConf(way config.Way) *config.Config {
	return &config.Config{
		Proxies: []config.Proxy{testutil.Named("auto", ttHTTPProxy(0, "auto"))},
		Ways:    []config.Way{testutil.Named("auto", way)},
	}
}

// routeConf is wayConf of a way that forks every way a way can: its routes end the path, leave after the hop before the
// fork, and go on through hops of their own, one of which forks again.
func routeConf() *config.Config {
	conf := wayConf(config.Way{
		Hops: routeHops("http://gate.hop:1"),
		Routes: []config.Route{
			{Match: routeMatch("domain", "ads.example", "*.ads.example"), Action: config.ActionReject},
			{Match: routeMatch("domain", "keep.cn.example")},
			{Match: routeMatch("list", "cn"), Action: config.ActionDirect},
			{Match: routeMatch("geoip", "private"), Action: config.ActionDirect},
			{Match: routeMatch("domain", "*.jp.example"), Hops: routeHops("http://jp.hop:2"), Routes: []config.Route{
				{Match: routeMatch("port", "22"), Action: config.ActionReject},
				// Written as those of a way are: the hop nearest to the destination first.
				{Match: routeMatch("domain", "*.osaka.jp.example"), Hops: routeHops("http://osaka-exit.hop:4", "http://osaka.hop:3")},
			}},
			{Match: routeMatch("protocol", "http"), Hops: routeHops("http://jp.hop:2")},
		},
	})
	conf.Lists = []config.List{{Name: "cn", Entries: []string{"cn.example", "203.0.113.0/24"}}}
	return conf
}

// routeBase dials nothing: each dial is recorded with the CONNECTs made over it, as "gate.hop:1 > example.com:443",
// the hops a connection crosses, each an HTTP proxy, and its target.
type routeBase struct {
	mu    sync.Mutex
	paths []string
}

func (base *routeBase) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	base.mu.Lock()
	index := len(base.paths)
	base.paths = append(base.paths, address)
	base.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodConnect {
				return
			}
			base.mu.Lock()
			base.paths[index] += " > " + request.Host
			base.mu.Unlock()
			io.WriteString(server, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
	}()
	return client, nil
}

func (base *routeBase) recorded() []string {
	base.mu.Lock()
	defer base.mu.Unlock()
	return slices.Clone(base.paths)
}

// routeApp is a runtime with what the routes ask of it, conf applied but for running anything: no geoip, the lists and the
// hosts of conf, and the statistics of what conf runs. It checks and resolves conf.
func routeApp(test *testing.T, conf *config.Config) *Engine {
	test.Helper()
	if err := sections.Resolve(conf); err != nil {
		test.Fatal(err)
	}
	a := New(test.TempDir())
	test.Cleanup(a.Stop)
	a.configureLists(conf)
	a.hosts.Set(conf.DNS, a.hostsFiles.Hosts)
	a.metrics.Sync(countedOf(rulesOf(conf), conf))
	a.applied.Store(conf)
	return a
}

// routeAssembly is the conf of a, whose dials from this machine base makes and whose no_proxy list is noProxy.
func routeAssembly(a *Engine, base outbound.Base, noProxy ...string) *assembly {
	s := &assembly{
		Engine: a, conf: a.applied.Load(), base: base,
		facts: capture.Facts{NoProxy: noProxy}, matcher: hostmatcher.NewMatcher(noProxy),
	}
	s.resolvers = dns.NewResolvers(s.conf.DNS, dns.Options{Way: s.queryWay})
	return s
}

// routeRule is the proxy or the forward called name of the conf of a.
func routeRule(test *testing.T, a *Engine, name string) rule {
	test.Helper()
	for _, r := range rulesOf(a.applied.Load()) {
		if r.Name == name {
			return r
		}
	}
	test.Fatalf("no proxy and no forward is called %s", name)
	return rule{}
}

// routeDialer is the dialer of the proxy or the forward of a called name, whose dials from this machine base makes and
// whose no_proxy list is noProxy.
func routeDialer(test *testing.T, a *Engine, name string, base bridge.Dialer, noProxy ...string) bridge.Dialer {
	test.Helper()
	s := routeAssembly(a, outbound.New(base, nil), noProxy...)
	r := routeRule(test, a, name)
	way := a.metrics.Rule(name).Of(r.counted())
	dialer, err := s.dialer(context.Background(), r, way, true)
	if err != nil {
		test.Fatal(err)
	}
	return way.WrapDialer(dialer)
}

// routeStats are the statistics of the proxy or the forward of a called name.
func routeStats(test *testing.T, a *Engine, name string) ruleStatistics {
	test.Helper()
	for _, rule := range gather(test, a.metrics).Rules {
		if rule.Name == name {
			return rule
		}
	}
	test.Fatalf("no statistics of %s", name)
	return ruleStatistics{}
}

// routeTotals are how many connections took each route of rule, by its path.
func routeTotals(rule ruleStatistics) map[string]int64 {
	totals := map[string]int64{}
	for _, route := range rule.Routes {
		totals[route.Path] = route.Stats.Total
	}
	return totals
}

// TestRoutesDecideThePathOfEachDial checks that the dialer of a proxy sends each connection along the path the routes
// give it through the tree of its way: nowhere, from this machine, out after the hops before a fork, as the
// connections no route matches, or on through the hops of a route, and of a route after it.
func TestRoutesDecideThePathOfEachDial(test *testing.T) {
	envShuntSetenv(test, "", "")
	a := routeApp(test, routeConf())
	recorder := &routeBase{}
	dialer := routeDialer(test, a, "auto", recorder, "nas.lan")
	// The ctx of a captured flow that was sniffed: HTTP, to a domain of no route.
	sniffed := sniffedContext(test, "sniffed.example")
	for _, scenario := range []struct {
		name   string
		ctx    context.Context
		target string
		// want is the path of the connection; empty for one that is refused.
		want string
		// exit is the hop it leaves from, by its index in the tree, and path those it crosses, from that one back.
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
		{"no_proxy before the routes", nil, "nas.lan:22", "nas.lan:22", "", []int{0}},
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
			ctx, cancel := context.WithTimeout(parent, ttWait)
			defer cancel()
			conn, err := dialer.DialContext(ctx, "tcp", scenario.target)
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
			// The statistics tell the same path: the hop the connection leaves from, and those before it.
			connections := a.metrics.Connections("auto")
			if len(connections) != 1 {
				test.Fatalf("live connections = %+v, want this one", connections)
			}
			path := make([]int, len(connections[0].Path))
			for i, hop := range connections[0].Path {
				path[i] = hop.Index
			}
			if connections[0].Via != scenario.exit || !slices.Equal(path, scenario.path) {
				test.Fatalf("the connection leaves from %q by the hops %v, want from %q by %v", connections[0].Via, path, scenario.exit, scenario.path)
			}
		})
	}
	// Every hop of the tree is one of the way, dialed through the one before it on its path, and counted on its own:
	// the two routes through jp.hop have a hop each.
	hops := routeStats(test, a, "auto").Forward
	var parents []int
	var dials []int64
	for _, hop := range hops {
		parents = append(parents, hop.ParentIndex)
		dials = append(dials, hop.URLs[0].Stats.Dials)
	}
	if !slices.Equal(parents, []int{-1, 0, 3, 1, 0}) || !slices.Equal(dials, []int64{6, 2, 1, 1, 1}) {
		test.Fatalf("the hops are dialed through %v, %v times, want through [-1 0 3 1 0], [6 2 1 1 1] times", parents, dials)
	}
}

// sniffedContext is the ctx a sniff.Handler serves a flow with, an HTTP request to host that it read; the flow is
// served until the test ends.
func sniffedContext(test *testing.T, host string) context.Context {
	test.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	test.Cleanup(func() {
		close(done)
		client.Close()
	})
	go client.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
	got := make(chan context.Context, 1)
	handler := &sniff.Handler{Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		got <- ctx
		<-done
	})}
	go handler.ServeFlow(context.Background(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:80"), netip.MustParseAddrPort("192.168.1.7:50000"), server))
	select {
	case ctx := <-got:
		if sniff.ProtocolOf(ctx) != sniff.HTTP || netflow.Domain(ctx) != host {
			test.Fatalf("the flow was sniffed as %q to %q, want http to %q", sniff.ProtocolOf(ctx), netflow.Domain(ctx), host)
		}
		return ctx
	case <-time.After(ttWait):
		test.Fatal("the flow was not sniffed")
		return nil
	}
}

// TestLocateAndResolve checks what the runtime answers the routes: an address that is not public is private whatever
// geoip knows, and a domain has no address while geoip resolves none.
func TestLocateAndResolve(test *testing.T) {
	a := routeApp(test, routeConf())
	env := a.env()
	if location, err := env.Locate(context.Background(), netip.MustParseAddr("192.168.1.1")); err != nil || location != (route.Location{Private: true}) {
		test.Fatalf("Locate of a private address = %+v, %v", location, err)
	}
	if location, err := env.Locate(context.Background(), netip.MustParseAddr("8.8.8.8")); !errors.Is(err, geoip.ErrDisabled) || location != (route.Location{}) {
		test.Fatalf("Locate without geoip = %+v, %v, want ErrDisabled", location, err)
	}
	if addrs, err := env.Resolve(context.Background(), "example.com"); !errors.Is(err, geoip.ErrNamesDisabled) || len(addrs) != 0 {
		test.Fatalf("Resolve without geoip = %v, %v, want ErrNamesDisabled", addrs, err)
	}
	request := route.NewRequest("tcp", "www.cn.example:443")
	if list := env.List("cn"); list == nil || list.Match(context.Background(), env, &request) != route.Yes || env.List("other") != nil {
		test.Fatal("List does not return the lists of the runtime")
	}
}

// TestAProxyRestartsWithTheRoutesOfItsWay checks that a change of the routes of a way, or of their hops, restarts what
// goes out by it alone.
func TestAProxyRestartsWithTheRoutesOfItsWay(test *testing.T) {
	fingerprints := func(change func(way config.Way)) map[string]string {
		conf := routeConf()
		testutil.Put(&conf.Proxies, "other", ttHTTPProxy(0, ""))
		change(value.Get(conf.Ways, "auto"))
		return fingerprintsFor(test, conf)
	}
	before := fingerprints(func(config.Way) {})
	for what, change := range map[string]func(config.Way){
		"the hops of a route after another": func(way config.Way) { way.Routes[4].Routes[1].Hops[0] = config.Hop{"http://kyoto.hop:5"} },
		"the action of a route":             func(way config.Way) { way.Routes[0].Action = config.ActionDirect },
	} {
		if after := fingerprints(change); before["auto"] == after["auto"] || before["other"] != after["other"] {
			test.Errorf("a change of %s did not restart the proxy of the way alone", what)
		}
	}
}

// TestRoutesThroughARunningApp checks the routes of a way from the listener of a proxy to the targets: a request
// is refused, sent from this machine or sent on through the hop of a route, which is a proxy of the same runtime.
func TestRoutesThroughARunningApp(test *testing.T) {
	envShuntSetenv(test, "", "")
	target := ttHTTPTarget(test)
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		test.Fatal(err)
	}
	exitPort, exit := ttFreePort(test)
	hop := routeHops("http://" + exit)
	conf := wayConf(config.Way{Routes: []config.Route{
		{Match: routeMatch("list", "blocked"), Action: config.ActionReject},
		{Match: routeMatch("domain", "via.example"), Hops: hop},
		{Match: config.Match{Kinds: map[string][]string{"ip": {"127.0.0.1"}, "port": {targetURL.Port()}}}, Hops: hop},
	}})
	conf.Lists = []config.List{{Name: "blocked", Entries: []string{"blocked.example"}}}
	testutil.Put(&conf.Proxies, "exit", ttHTTPProxy(exitPort, ""))
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("auto")}
	exitDials := func() int64 { return routeStats(test, app.Engine, "exit").Stats.Dials }

	// On through the hop of the route, which is the proxy exit.
	if status, err := requestThrough(test, proxyURL, target.URL); err != nil || status != 200 {
		test.Fatalf("request by the route through a hop of its own = %d, %v, want 200", status, err)
	}
	if dials := exitDials(); dials != 1 {
		test.Fatalf("the proxy exit dialled %d times, want once, for the request routed through it", dials)
	}
	// Refused by the route of the list.
	if status, err := requestThrough(test, proxyURL, "http://www.blocked.example/"); err == nil && status == 200 {
		test.Fatalf("request to a domain of the rejected list = %d, want it refused", status)
	}
	if dials := exitDials(); dials != 1 {
		test.Fatalf("the proxy exit dialled %d times, want the rejected request to dial nothing", dials)
	}

	// A reload with the route gone sends the same request from this machine.
	if err := app.set(test, func(conf *config.Config) {
		testutil.Put(&conf.Ways, "auto", config.Way{Routes: value.Get(conf.Ways, "auto").Routes[:2]})
	}); err != nil {
		test.Fatal(err)
	}
	proxyURL.Host = app.ruleAddress("auto")
	if status, err := requestThrough(test, proxyURL, target.URL); err != nil || status != 200 {
		test.Fatalf("request without the route = %d, %v, want 200", status, err)
	}
	if dials := exitDials(); dials != 1 {
		test.Fatalf("the proxy exit dialled %d times, want the request no route matches to leave from this machine", dials)
	}
}

// TestRoutesDecideEachDestinationOfAUDPSession checks that the routes of a way decide each destination of one UDP
// session, whatever udp.nat: a full-cone socket, opened before any destination is known, could not follow them.
func TestRoutesDecideEachDestinationOfAUDPSession(test *testing.T) {
	envShuntSetenv(test, "", "")
	allowed, refused := testutil.UDPEcho(test), testutil.UDPEcho(test)
	a := routeApp(test, wayConf(config.Way{Routes: []config.Route{
		{Match: config.Match{Kinds: map[string][]string{"network": {"udp"}, "port": {strconv.Itoa(refused.Port)}}}, Action: config.ActionReject},
	}}))
	r := routeRule(test, a, "auto")
	base := &controlDialer{}
	assembled := routeAssembly(a, outbound.New(base, base))
	assembled.conf.UDP = config.UDP{NAT: config.UDPNATFullCone}
	dialer, err := assembled.dialer(context.Background(), r, a.metrics.Rule(r.Name).Of(r.counted()), true)
	if err != nil {
		test.Fatal(err)
	}
	client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 1), Port: 50000}
	conn := udpSession(test, assembled.packets(r, dialer, nil, false), client)
	// The datagram to the rejected destination is lost, as one a firewall drops: only the other has an echo.
	conn.WriteTo([]byte("refused"), refused)
	if _, err := conn.WriteTo([]byte("allowed"), allowed); err != nil {
		test.Fatal(err)
	}
	type echo struct {
		source  net.Addr
		payload string
		err     error
	}
	echoes := make(chan echo, 1)
	go func() {
		buf := make([]byte, 64)
		n, source, err := conn.ReadFrom(buf)
		echoes <- echo{source: source, payload: string(buf[:n]), err: err}
	}()
	select {
	case got := <-echoes:
		if got.err != nil || got.payload != "allowed" || got.source.String() != allowed.String() {
			test.Fatalf("echo = %q from %v, %v, want that of %s", got.payload, got.source, got.err, allowed)
		}
	case <-time.After(ttWait):
		conn.Close()
		test.Fatal("no echo from the destination no route rejects")
	}
	want := []dialed{{network: "udp", address: allowed.String(), client: client.String()}}
	if got := base.recorded(); !slices.Equal(got, want) || len(base.listened()) != 0 {
		test.Fatalf("base dials %+v and packet listens %+v, want the dial %+v alone", got, base.listened(), want)
	}
}

// TestRoutesByAListOfRules checks that a list read in a format of rules routes by its rules, its exceptions included:
// what holds it is no set of domains, and the routes match it all the same.
func TestRoutesByAListOfRules(test *testing.T) {
	envShuntSetenv(test, "", "")
	file := filepath.Join(test.TempDir(), "gfwlist.txt")
	// As gfwlist is published: the rules of AutoProxy, in base64.
	content := "[AutoProxy 0.2.9]\n||blocked.example\n|https://www.pathed.example/some/page\n@@||open.blocked.example\n"
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString([]byte(content))), 0o600); err != nil {
		test.Fatal(err)
	}
	conf := wayConf(config.Way{Routes: []config.Route{{Match: routeMatch("list", "gfw"), Action: config.ActionReject}}})
	conf.Lists = []config.List{{Name: "gfw", Sources: []config.Source{{File: file, Format: lists.FormatAutoProxy}}}}
	recorder := &routeBase{}
	dialer := routeDialer(test, routeApp(test, conf), "auto", recorder)
	for target, listed := range map[string]bool{
		"blocked.example:443": true, "a.blocked.example:443": true, "www.pathed.example:443": true,
		"open.blocked.example:443": false, "pathed.example:443": false, "other.example:443": false,
	} {
		before := len(recorder.recorded())
		ctx, cancel := context.WithTimeout(context.Background(), ttWait)
		conn, err := dialer.DialContext(ctx, "tcp", target)
		cancel()
		if conn != nil {
			conn.Close()
		}
		dials := recorder.recorded()[before:]
		if listed && (!errors.Is(err, syscall.ECONNREFUSED) || len(dials) != 0) {
			test.Errorf("dial of %s = %v after the dials %q, want it refused as the list has it", target, err, dials)
		}
		if !listed && (err != nil || !slices.Equal(dials, []string{target})) {
			test.Errorf("dial of %s = %v after the dials %q, want it dialled as the list has it not", target, err, dials)
		}
	}
}

// namedWayConf is wayConf of a way whose routes send connections on by the way office, at its fork and after the hop of a
// route, and office, by which a proxy of that name goes, whose own routes send HTTP from this machine.
func namedWayConf() *config.Config {
	conf := wayConf(config.Way{Hops: routeHops("http://gate.hop:1"), Routes: []config.Route{
		{Match: routeMatch("domain", "*.office.example"), ForwardWay: "office"},
		{Match: routeMatch("domain", "*.deep.example"), Hops: routeHops("http://jp.hop:2"), Routes: []config.Route{{ForwardWay: "office"}}},
	}})
	testutil.Put(&conf.Proxies, "office", ttHTTPProxy(0, "office"))
	testutil.Put(&conf.Ways, "office", config.Way{Hops: routeHops("http://office.hop:5"), Routes: []config.Route{
		{Match: routeMatch("protocol", "http"), Action: config.ActionDirect},
	}})
	return conf
}

// TestRoutesGoOnByAWay checks that a route that names a way sends its connections on as that way takes its own: through
// its hops and its routes, from this machine whatever hops come before the fork; and that they count in the hops and the
// routes of what dials them, not in those of another proxy of that way.
func TestRoutesGoOnByAWay(test *testing.T) {
	envShuntSetenv(test, "", "")
	a := routeApp(test, namedWayConf())
	recorder := &routeBase{}
	dialer := routeDialer(test, a, "auto", recorder)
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
			ctx, cancel := context.WithTimeout(scenario.ctx, ttWait)
			defer cancel()
			conn, err := dialer.DialContext(ctx, "tcp", scenario.target)
			if err != nil {
				test.Fatal(err)
			}
			defer conn.Close()
			if dials := recorder.recorded()[before:]; !slices.Equal(dials, []string{scenario.want}) {
				test.Fatalf("dials = %q, want %q alone", dials, scenario.want)
			}
			connections := routeStats(test, a, "auto").Connections
			if len(connections) != 1 {
				test.Fatalf("live connections = %+v, want this one", connections)
			}
			path := make([]int, len(connections[0].Path))
			for i, hop := range connections[0].Path {
				path[i] = hop.Index
			}
			if connections[0].Via != scenario.exit || !slices.Equal(path, scenario.path) {
				test.Fatalf("the connection leaves from %q by the hops %v, want from %q by %v", connections[0].Via, path, scenario.exit, scenario.path)
			}
		})
	}
	// The hops of the way named are in the tree once for each route that names it, dialed from this machine.
	auto, office := routeStats(test, a, "auto"), routeStats(test, a, "office")
	var hops []string
	for _, hop := range auto.Forward {
		hops = append(hops, fmt.Sprintf("%s through %d, %d dials", hop.URLs[0].URL, hop.ParentIndex, hop.URLs[0].Stats.Dials))
	}
	if want := []string{
		"http://gate.hop:1 through -1, 1 dials", "http://office.hop:5 through -1, 1 dials",
		"http://jp.hop:2 through 0, 0 dials", "http://office.hop:5 through -1, 1 dials",
	}; !slices.Equal(hops, want) {
		test.Errorf("hops of auto = %q, want %q", hops, want)
	}
	// Each connection counts in every route it took, those of the way named among them, and where it matched none of a
	// fork, in none of it.
	if got, want := routeTotals(auto), map[string]int64{"*": 1, "0": 2, "0.0": 1, "0.*": 1, "1": 1, "1.0": 1, "1.0.*": 1}; !maps.Equal(got, want) {
		test.Errorf("routes of auto = %v, want %v", got, want)
	}
	if len(office.Forward) != 1 || office.Forward[0].URLs[0].Stats.Dials != 0 || office.Stats.Total != 0 || len(routeTotals(office)) != 0 {
		test.Errorf("the proxy office counted %+v, want nothing of what auto dials", office)
	}
}

// TestRoutesGoOnByAWayOfNoProxy checks that a route goes on by a way whose only proxy is disabled, and that the
// connection counts by the routes it took all the same.
func TestRoutesGoOnByAWayOfNoProxy(test *testing.T) {
	envShuntSetenv(test, "", "")
	conf := namedWayConf()
	office := value.Get(conf.Proxies, "office")
	office.Enabled = new(false)
	testutil.Put(&conf.Proxies, "office", office)
	a := routeApp(test, conf)
	dialer := routeDialer(test, a, "auto", &routeBase{})
	ctx, cancel := context.WithTimeout(context.Background(), ttWait)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", "x.deep.example:443")
	if err != nil {
		test.Fatal(err)
	}
	defer conn.Close()
	snapshot := gather(test, a.metrics)
	if len(snapshot.Rules) != 1 {
		test.Fatalf("rules counted = %d, want auto alone", len(snapshot.Rules))
	}
	if got, want := routeTotals(snapshot.Rules[0]), map[string]int64{"1": 1, "1.0": 1, "1.0.*": 1}; !maps.Equal(got, want) {
		test.Errorf("routes of auto = %v, want %v", got, want)
	}
}

// TestAProxyRestartsWithTheWaysItsRoutesName checks that a change of a way, or of the resolver it names, restarts what
// goes out by it and what the routes of another way send on by it, and nothing else.
func TestAProxyRestartsWithTheWaysItsRoutesName(test *testing.T) {
	fingerprints := func(change func(*config.Config)) map[string]string {
		conf := namedWayConf()
		testutil.Put(&conf.Proxies, "other", ttHTTPProxy(0, ""))
		office := value.Get(conf.Ways, "office")
		office.DNS = "office"
		testutil.Put(&conf.Ways, "office", office)
		conf.DNS.Resolvers = []config.Resolver{{Name: "office", Servers: []string{"tcp://192.0.2.53"}}}
		change(conf)
		return fingerprintsFor(test, conf)
	}
	before := fingerprints(func(*config.Config) {})
	for what, change := range map[string]func(*config.Config){
		"the hops of a way":   func(conf *config.Config) { value.Get(conf.Ways, "office").Hops[0] = config.Hop{"http://office.hop:6"} },
		"the routes of a way": func(conf *config.Config) { value.Get(conf.Ways, "office").Routes[0].Action = config.ActionReject },
		"the resolver of a way": func(conf *config.Config) {
			testutil.Put(&conf.DNS.Resolvers, "office", config.Resolver{Servers: []string{"tcp://192.0.2.54"}})
		},
	} {
		after := fingerprints(change)
		if before["auto"] == after["auto"] || before["office"] == after["office"] || before["other"] != after["other"] {
			test.Errorf("a change of %s did not restart the proxies that go by it alone", what)
		}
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
			conf := routeConf()
			conf.Forwards = []config.Forward{{Name: "port", Listen: ttLoopback(0), Forward: scenario.to, ForwardWay: "auto"}}
			a := routeApp(test, conf)
			recorder := &routeBase{}
			dialer := routeDialer(test, a, "port", recorder, "nas.lan")
			parent := context.Background()
			if scenario.client != "" {
				parent = sniffedContext(test, scenario.client)
			}
			ctx, cancel := context.WithTimeout(parent, ttWait)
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

// TestForwardConnectionsAreRoutedByWhatTheySend checks a forward of a runtime that runs: its target is dialled as the routes
// match the Host each client sends, by another way or not at all.
func TestForwardConnectionsAreRoutedByWhatTheySend(test *testing.T) {
	envShuntSetenv(test, "", "")
	target := ttHTTPTarget(test).Listener.Addr().String()
	exitPort, exit := ttFreePort(test)
	app := newTestApp(test, &config.Config{
		Proxies:  []config.Proxy{testutil.Named("exit", ttHTTPProxy(exitPort, ""))},
		Forwards: []config.Forward{{Name: "port", Listen: ttLoopback(0), Forward: config.Address(target), ForwardWay: "auto"}},
		Ways: []config.Way{
			{Name: "auto", Routes: []config.Route{
				{Match: routeMatch("domain", "via.example"), ForwardWay: "exit"},
				{Match: routeMatch("domain", "blocked.example"), Action: config.ActionReject},
			}},
			{Name: "exit", Hops: routeHops("http://" + exit)},
		},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * ttWait, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, scenario := range []struct {
		host   string
		status int
		// dials are those of the proxy exit once the request ended.
		dials int64
	}{
		{"other.example", http.StatusOK, 0},
		{"via.example", http.StatusOK, 1},
		{"blocked.example", 0, 1},
	} {
		request, err := http.NewRequest(http.MethodGet, "http://"+app.ruleAddress("port"), nil)
		if err != nil {
			test.Fatal(err)
		}
		request.Host = scenario.host
		status := 0
		response, err := client.Do(request)
		if err == nil {
			response.Body.Close()
			status = response.StatusCode
		}
		if status != scenario.status {
			test.Errorf("request of %s = %d, %v, want %d", scenario.host, status, err, scenario.status)
		}
		if dials := routeStats(test, app.Engine, "exit").Stats.Dials; dials != scenario.dials {
			test.Errorf("the proxy exit dialled %d times after the request of %s, want %d", dials, scenario.host, scenario.dials)
		}
	}
	// The request refused is a dial of its route, and no connection of it.
	if got, want := routeTotals(routeStats(test, app.Engine, "port")), map[string]int64{"*": 1, "0": 1, "1": 0}; !maps.Equal(got, want) {
		test.Errorf("routes of the forward = %v, want %v", got, want)
	}
}
