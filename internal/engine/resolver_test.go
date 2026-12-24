package engine

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/sections"
)

// TestWayResolvesByItsDNS has a way dial the domain of a target at the address the resolver it names answers, a domain
// no other resolver knows, the queries going through the way itself, by another way, or from this machine: those that go
// by the way itself show in the targets of the proxy, and those by another in none but the targets of the proxy its
// server is.
func TestWayResolvesByItsDNS(test *testing.T) {
	envShuntSetenv(test, "", "")
	server := testutil.DNSZone(test, map[string][]netip.Addr{"app.jumpway.test": {netip.MustParseAddr("127.0.0.1")}})
	empty := testutil.DNSZone(test, nil)
	target := ttHTTPTarget(test)
	port := strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port)
	address := server.TCP.String()
	byName := "localhost:" + strconv.Itoa(int(server.TCP.Port()))
	for _, mode := range []struct {
		name     string
		resolver config.Resolver
		// queried is the DNS server as the resolver names it, and queriedBy the proxy whose targets hold it, empty for none.
		queried, queriedBy string
	}{
		{name: "own_way", resolver: config.Resolver{}, queried: address, queriedBy: "resolved"},
		{name: "own_way_by_name", resolver: config.Resolver{ForwardWay: "resolved"}, queried: address, queriedBy: "resolved"},
		{name: "another_way", resolver: config.Resolver{ForwardWay: "other"}, queried: address, queriedBy: "exit"},
		// The way the queries borrow resolves nothing by its own dns, which has no address of the server.
		{name: "another_way_to_a_named_server", resolver: config.Resolver{ForwardWay: "other"}, queried: byName, queriedBy: "exit"},
		{name: "direct", resolver: config.Resolver{Direct: true}, queried: address},
	} {
		test.Run(mode.name, func(test *testing.T) {
			before := server.Queries.Load()
			mode.resolver.Servers = []string{"tcp://" + mode.queried}
			exitPort, exitAddress := ttFreePort(test)
			app := newTestApp(test, &config.Config{
				DNS: config.DNS{Resolvers: []config.Resolver{
					testutil.Named("local", mode.resolver),
					{Name: "empty", Servers: []string{"tcp://" + empty.TCP.String()}, Direct: true},
				}},
				Ways: []config.Way{
					{Name: "resolved", DNS: "local"},
					{Name: "other", Hops: []config.Hop{{"http://" + exitAddress}}, DNS: "empty"},
				},
				Proxies: []config.Proxy{
					testutil.Named("resolved", ttHTTPProxy(0, "resolved")),
					testutil.Named("other", ttHTTPProxy(0, "other")),
					testutil.Named("exit", ttHTTPProxy(exitPort, "")),
				},
			})
			if err := app.Reload(); err != nil {
				test.Fatal(err)
			}
			proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("resolved")}
			if code, err := requestThrough(test, proxyURL, "http://app.jumpway.test:"+port+"/"); err != nil || code != http.StatusOK {
				test.Fatalf("response through the proxy = %d, %v; want 200", code, err)
			}
			if server.Queries.Load() == before {
				test.Fatal("the DNS server the resolver names got no query")
			}
			if queries := empty.Queries.Load(); queries != 0 {
				test.Fatalf("the resolver of the borrowed way was asked %d times, want none", queries)
			}
			domain := "app.jumpway.test:" + port
			snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
				return slices.Contains(targetsOf(snapshot, "resolved"), domain) &&
					(mode.queriedBy == "" || slices.Contains(targetsOf(snapshot, mode.queriedBy), mode.queried))
			})
			for _, proxy := range []string{"resolved", "other", "exit"} {
				queried := slices.Contains(targetsOf(snapshot, proxy), mode.queried)
				if want := proxy == mode.queriedBy; queried != want {
					test.Errorf("the targets of %s, %q, hold the DNS server %v, want %v", proxy, targetsOf(snapshot, proxy), queried, want)
				}
			}
		})
	}
}

// targetsOf are the addresses of the targets of the rule called name in snapshot.
func targetsOf(snapshot statistics, name string) []string {
	var addresses []string
	for _, rule := range snapshot.Rules {
		if rule.Name != name {
			continue
		}
		for _, target := range rule.Targets {
			addresses = append(addresses, target.Address)
		}
	}
	return addresses
}

// TestForwardAndRouteResolveByTheDNSOfTheirWay has the target of a forward resolved by the resolver its way names, and
// what a route sends on as another way by that of the way it names, its own way naming none.
func TestForwardAndRouteResolveByTheDNSOfTheirWay(test *testing.T) {
	server := testutil.DNSZone(test, map[string][]netip.Addr{"app.jumpway.test": {netip.MustParseAddr("127.0.0.1")}})
	target := ttHTTPTarget(test)
	host := "app.jumpway.test:" + strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port)
	app := newTestApp(test, &config.Config{
		DNS: config.DNS{Resolvers: []config.Resolver{{Name: "local", Servers: []string{"tcp://" + server.TCP.String()}}}},
		Ways: []config.Way{
			{Name: "resolved", DNS: "local"},
			{Name: "routed", Routes: []config.Route{{
				Match: config.Match{Kinds: map[string][]string{"domain": {"app.jumpway.test"}}}, ForwardWay: "resolved",
			}}},
		},
		Proxies:  []config.Proxy{testutil.Named("routed", ttHTTPProxy(0, "routed"))},
		Forwards: []config.Forward{{Name: "forward", Listen: ttLoopback(0), Forward: config.Address(host), ForwardWay: "resolved"}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	response, err := (&http.Client{Timeout: ttWait}).Get("http://" + app.ruleAddress("forward") + "/")
	if err != nil {
		test.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		test.Fatalf("response through the forward = %d, want 200", response.StatusCode)
	}
	forwarded := server.Queries.Load()
	if forwarded == 0 {
		test.Fatal("the DNS server got no query of the forward")
	}
	proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("routed")}
	if code, err := requestThrough(test, proxyURL, "http://"+host+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response through the route = %d, %v; want 200", code, err)
	}
	if server.Queries.Load() == forwarded {
		test.Fatal("the DNS server got no query of the route")
	}
}

// TestWayFailsWithoutAnAddress has a way refuse a domain its resolver has no address of, rather than dial the domain as
// it is.
func TestWayFailsWithoutAnAddress(test *testing.T) {
	server := testutil.DNSZone(test, nil)
	target := ttHTTPTarget(test)
	app := newTestApp(test, &config.Config{
		DNS:     config.DNS{Resolvers: []config.Resolver{{Name: "empty", Servers: []string{"udp://" + server.UDP.String()}, Direct: true}}},
		Ways:    []config.Way{{Name: "resolved", DNS: "empty"}},
		Proxies: []config.Proxy{testutil.Named("resolved", ttHTTPProxy(0, "resolved")), testutil.Named("plain", ttHTTPProxy(0, ""))},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	// localhost resolves on this machine, which the way leaves to the resolver alone.
	port := strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port)
	proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("resolved")}
	if code, err := requestThrough(test, proxyURL, "http://localhost:"+port+"/"); err == nil && code == http.StatusOK {
		test.Fatal("the way dialled a domain its resolver has no address of")
	}
	plainURL := &url.URL{Scheme: "http", Host: app.ruleAddress("plain")}
	if code, err := requestThrough(test, plainURL, "http://localhost:"+port+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response through the proxy without a resolver = %d, %v; want 200", code, err)
	}
	if code, err := requestThrough(test, proxyURL, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("response to an IP through the way = %d, %v; want 200", code, err)
	}
}

// TestWayResolvesByTheHostsOfItsDNS has a way dial a domain at the address the hosts of its resolver map it to, without
// asking the servers of the resolver, which do not answer, and follow a change of them without the proxy restarting.
func TestWayResolvesByTheHostsOfItsDNS(test *testing.T) {
	target := ttHTTPTarget(test)
	port := strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port)
	closed := occupyPort(test).Addr().String()
	resolvers := func(domain string) []config.Resolver {
		return []config.Resolver{{Name: "lan",
			Servers: []string{"tcp://" + closed}, Direct: true, Hosts: map[string][]string{domain: {"127.0.0.1"}},
		}}
	}
	app := newTestApp(test, &config.Config{
		DNS:     config.DNS{Resolvers: resolvers("app.jumpway.test")},
		Ways:    []config.Way{{Name: "resolved", DNS: "lan"}},
		Proxies: []config.Proxy{testutil.Named("resolved", ttHTTPProxy(0, "resolved"))},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("resolved")}
	if code, err := requestThrough(test, proxyURL, "http://app.jumpway.test:"+port+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response through the proxy = %d, %v; want 200", code, err)
	}
	address := app.ruleAddress("resolved")
	if err := app.set(test, func(conf *config.Config) { conf.DNS.Resolvers = resolvers("other.jumpway.test") }); err != nil {
		test.Fatal(err)
	}
	if app.ruleAddress("resolved") != address {
		test.Fatal("the proxy restarted as the hosts of its resolver changed")
	}
	if code, err := requestThrough(test, proxyURL, "http://other.jumpway.test:"+port+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response to the domain the hosts map now = %d, %v; want 200", code, err)
	}
}

// TestResolverFingerprints has a change of a resolver, or of the way its queries go by, restart what resolves by it, a
// proxy, a forward or what a route sends on as a way that does, and that alone: the TUN, which answers by the default
// resolver, keeps running as another changes.
func TestResolverFingerprints(test *testing.T) {
	base := func() *config.Config {
		return &config.Config{
			DNS: config.DNS{Default: "main", Resolvers: []config.Resolver{
				{Name: "main", Servers: []string{"9.9.9.9"}},
				{Name: "g", Servers: []string{"1.1.1.1"}, ForwardWay: "via"},
				{Name: "h", Servers: []string{"8.8.8.8"}},
			}},
			Ways: []config.Way{
				{Name: "resolved", DNS: "g"},
				{Name: "plain"},
				{Name: "via"},
				{Name: "defaulted", DNS: "main"},
				{Name: "routed", Routes: []config.Route{{ForwardWay: "resolved"}}},
			},
			Proxies: []config.Proxy{
				testutil.Named("resolved", ttHTTPProxy(0, "resolved")),
				testutil.Named("plain", ttHTTPProxy(0, "plain")),
				testutil.Named("via", ttHTTPProxy(0, "via")),
				testutil.Named("defaulted", ttHTTPProxy(0, "defaulted")),
				testutil.Named("routed", ttHTTPProxy(0, "routed")),
			},
			Forwards: []config.Forward{{Name: "forward", Listen: ttLoopback(0), Forward: "app.jumpway.test:80", ForwardWay: "resolved"}},
			TUN:      config.TUN{Enabled: true},
		}
	}
	resolver := func(conf *config.Config, name string, change func(*config.Resolver)) {
		r := value.Get(conf.DNS.Resolvers, name)
		change(&r)
		testutil.Put(&conf.DNS.Resolvers, name, r)
	}
	// byG are those that resolve by the resolver g.
	byG := []string{"resolved", "routed", "forward"}
	before := fingerprintsFor(test, base())
	for _, change := range []struct {
		name    string
		change  func(*config.Config)
		changed []string
	}{
		{name: "servers", change: func(c *config.Config) {
			resolver(c, "g", func(r *config.Resolver) { r.Servers = []string{"9.9.9.9"} })
		}, changed: byG},
		{name: "way_of_the_queries", change: func(c *config.Config) {
			testutil.Put(&c.Ways, "via", config.Way{Hops: []config.Hop{{"socks5://192.0.2.1:1080"}}})
		}, changed: append([]string{"via"}, byG...)},
		{name: "another_resolver", change: func(c *config.Config) {
			resolver(c, "h", func(r *config.Resolver) { r.Idle = 3 })
		}},
		{name: "resolver_of_a_way", change: func(c *config.Config) { testutil.Put(&c.Ways, "plain", config.Way{DNS: "h"}) }, changed: []string{"plain"}},
		{name: "default_servers", change: func(c *config.Config) {
			resolver(c, "main", func(r *config.Resolver) { r.Servers = []string{"1.0.0.1"} })
		}, changed: []string{"defaulted", sections.EntryTUN}},
		// The TUN follows the default to another resolver; the ways name theirs, whatever the default.
		{name: "default_switch", change: func(c *config.Config) { c.DNS.Default = "h" }, changed: []string{sections.EntryTUN}},
		{name: "default_switch_beside_the_tun", change: func(c *config.Config) { c.TUN.DNS, c.DNS.Default = "main", "h" }},
		// The TUN answering by a resolver it names restarts with that one, and no longer with the default.
		{name: "tun_by_a_resolver", change: func(c *config.Config) { c.TUN.DNS = "h" }, changed: []string{sections.EntryTUN}},
		{name: "resolver_of_the_tun", change: func(c *config.Config) {
			c.TUN.DNS = "h"
			resolver(c, "h", func(r *config.Resolver) { r.Idle = 3 })
		}, changed: []string{sections.EntryTUN}},
		{name: "default_beside_the_tun", change: func(c *config.Config) {
			c.TUN.DNS = "h"
			resolver(c, "main", func(r *config.Resolver) { r.Servers = []string{"1.0.0.1"} })
		}, changed: []string{"defaulted", sections.EntryTUN}},
		// The resolver of TPROXY, which is off, tells nothing of the TUN that runs.
		{name: "tproxy_dns", change: func(c *config.Config) { c.TPROXY.DNS = "h" }},
		// The hosts change in what runs, which restarts with none.
		{name: "resolver_hosts", change: func(c *config.Config) {
			resolver(c, "g", func(r *config.Resolver) {
				r.Hosts, r.SystemHosts = map[string][]string{"nas.lan": {"192.168.1.2"}}, true
			})
		}},
		{name: "default_hosts", change: func(c *config.Config) {
			resolver(c, "main", func(r *config.Resolver) {
				r.Hosts, r.SystemHosts = map[string][]string{"nas.lan": {"192.168.1.2"}}, true
			})
		}},
		{name: "hosts_files", change: func(c *config.Config) {
			for _, name := range value.Names(c.DNS.Resolvers) {
				resolver(c, name, func(r *config.Resolver) {
					r.HostsFiles = []config.HostsFile{{URL: "https://example.com/hosts", Download: config.Download{ForwardWay: "plain"}}}
				})
			}
		}},
		{name: "fake_ip", change: func(c *config.Config) { c.DNS.FakeIP.Enabled = true }, changed: []string{sections.EntryTUN}},
	} {
		test.Run(change.name, func(test *testing.T) {
			conf := base()
			change.change(conf)
			after := fingerprintsFor(test, conf)
			for _, name := range []string{"resolved", "plain", "via", "defaulted", "routed", "forward", sections.EntryTUN} {
				if before[name] == "" {
					test.Fatalf("%s has no fingerprint", name)
				}
				if changed := after[name] != before[name]; changed != slices.Contains(change.changed, name) {
					test.Errorf("the fingerprint of %s changed %v, want %v", name, changed, !changed)
				}
			}
		})
	}
}

// TestRoutesComeBeforeTheDNSOfAWay has a way that names a resolver and forks match a connection by its domain first,
// whatever address the resolver has of it, and only then resolve the domain of what leaves through the way: a domain a
// route refuses is refused, one a route sends out from this machine is dialled as it is, which the resolver has no
// address of, and the rest is dialled at the address the resolver answers.
func TestRoutesComeBeforeTheDNSOfAWay(test *testing.T) {
	local := netip.MustParseAddr("127.0.0.1")
	server := testutil.DNSZone(test, map[string][]netip.Addr{"app.jumpway.test": {local}, "refused.jumpway.test": {local}})
	target := ttHTTPTarget(test)
	port := strconv.Itoa(target.Listener.Addr().(*net.TCPAddr).Port)
	app := newTestApp(test, &config.Config{
		DNS: config.DNS{Resolvers: []config.Resolver{{Name: "local", Servers: []string{"tcp://" + server.TCP.String()}}}},
		Ways: []config.Way{{Name: "routed", DNS: "local", Routes: []config.Route{
			{Match: config.Match{Kinds: map[string][]string{"domain": {"refused.jumpway.test"}}}, Action: config.ActionReject},
			{Match: config.Match{Kinds: map[string][]string{"domain": {"localhost"}}}, Action: config.ActionDirect},
		}}},
		Proxies: []config.Proxy{testutil.Named("routed", ttHTTPProxy(0, "routed"))},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	proxyURL := &url.URL{Scheme: "http", Host: app.ruleAddress("routed")}
	if code, err := requestThrough(test, proxyURL, "http://app.jumpway.test:"+port+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response to a domain of the resolver = %d, %v; want 200", code, err)
	}
	if server.Queries.Load() == 0 {
		test.Fatal("the DNS server the way resolves by got no query")
	}
	if code, err := requestThrough(test, proxyURL, "http://refused.jumpway.test:"+port+"/"); err == nil && code == http.StatusOK {
		test.Fatal("the way dialled a domain its route refuses, at the address its resolver has of it")
	}
	// localhost resolves on this machine alone: the resolver has no address of it, see TestWayFailsWithoutAnAddress.
	if code, err := requestThrough(test, proxyURL, "http://localhost:"+port+"/"); err != nil || code != http.StatusOK {
		test.Fatalf("response to a domain a route sends out from this machine = %d, %v; want 200", code, err)
	}
	// The queries went through the way itself, which has no hop: they show in the targets of the proxy, leaving from this machine.
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		return slices.Contains(targetsOf(snapshot, "routed"), server.TCP.String())
	})
	if !slices.Contains(targetsOf(snapshot, "routed"), "app.jumpway.test:"+port) {
		test.Errorf("the targets of the proxy, %q, lack the domain it resolved", targetsOf(snapshot, "routed"))
	}
}
