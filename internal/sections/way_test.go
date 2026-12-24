package sections

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/ways"
)

// parse is the config of text, which is valid.
func parse(t *testing.T, text string) *config.Config {
	t.Helper()
	conf, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(conf); err != nil {
		t.Fatal(err)
	}
	return conf
}

// A hop names servers among its URLs; what it names goes through their URLs, each once, in place.
func TestResolveServers(t *testing.T) {
	conf := parse(t, `
servers:
- {name: hk, urls: ["socks5://hk.example:1080"]}
- {name: jp, urls: ["ssh://user@jp.example:22"]}
- {name: overseas, urls: [hk, jp]}
- {name: all, urls: [overseas, hk, "socks5://sg.example:1080"]}
ways:
- name: w
  hops: [[overseas, "http://gate.example:8080", hk]]
  routes:
  - match: {domain: [example.com]}
    hops: [[all]]
`)
	hops, routes := value.Get(conf.Ways, "w").Hops, value.Get(conf.Ways, "w").Routes
	if err := Resolve(conf); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ got, want []config.Hop }{
		"way":   {value.Get(conf.Ways, "w").Hops, []config.Hop{{"socks5://hk.example:1080", "ssh://user@jp.example:22", "http://gate.example:8080"}}},
		"route": {value.Get(conf.Ways, "w").Routes[0].Hops, []config.Hop{{"socks5://hk.example:1080", "ssh://user@jp.example:22", "socks5://sg.example:1080"}}},
	} {
		if !reflect.DeepEqual(test.got, test.want) {
			t.Errorf("hops of the %s = %v, want %v", name, test.got, test.want)
		}
	}
	if hops[0][0] != "overseas" || routes[0].Hops[0][0] != "all" {
		t.Errorf("resolved in place of a copy: %v and %v", hops, routes[0].Hops)
	}
	// What is named is left as it is.
	if got, want := slices.Sorted(slices.Values(value.Names(conf.Servers))), []string{"all", "hk", "jp", "overseas"}; !slices.Equal(got, want) {
		t.Errorf("the servers are %q, want %q", got, want)
	}
	if !reflect.DeepEqual(value.Get(conf.Servers, "overseas").URLs, config.Hop{"hk", "jp"}) {
		t.Errorf("the server overseas = %v", value.Get(conf.Servers, "overseas").URLs)
	}
}

// TestValidateWays covers the names of the ways and their hops; ways.TestCheckRoutes covers their routes.
func TestValidateWays(t *testing.T) {
	through := func(hops ...config.Hop) *config.Config {
		return &config.Config{Ways: []config.Way{{Name: "w", Hops: hops}}}
	}
	runValidateCases(t, []validateCase{
		{name: "empty_way", conf: through()},
		{name: "empty_name", conf: &config.Config{Ways: []config.Way{{Name: ""}}}, wantError: `ways: the name "" must not be empty, nor start or end with whitespace`},
		{name: "name_with_space_at_its_end", conf: &config.Config{Ways: []config.Way{{Name: "w "}}}, wantError: `ways: the name "w " must not be empty, nor start or end with whitespace`},
		{name: "name_with_slash", conf: &config.Config{Ways: []config.Way{{Name: "a/b"}}}, wantError: `ways: the name "a/b" must not contain "/"`},
		{name: "empty_hop", conf: through(config.Hop{}), wantError: "ways[w].hops[0] has no proxy URL and names no server"},
		{name: "empty_url", conf: through(config.Hop{""}), wantError: "ways[w].hops[0] has an empty proxy URL"},
		{name: "whitespace_url", conf: through(config.Hop{" \t\n"}), wantError: "ways[w].hops[0] has an empty proxy URL"},
		{
			name: "invalid_url", conf: through(config.Hop{"socks5://[::1"}),
			wantError: `ways[w].hops[0]: invalid proxy URL "socks5://[::1": parse "socks5://[::1": missing ']' in host (e.g. socks5://host:1080)`,
		},
		{
			name: "ip_without_scheme", conf: through(config.Hop{"127.0.0.1:1080"}),
			wantError: `ways[w].hops[0]: invalid proxy URL "127.0.0.1:1080": parse "127.0.0.1:1080": first path segment in URL cannot contain colon (e.g. socks5://host:1080)`,
		},
		{name: "scheme_missing", conf: through(config.Hop{"//host:1080"}), wantError: `ways[w].hops[0]: proxy URL "//host:1080" has no scheme (e.g. socks5://host:1080)`},
		{name: "path", conf: through(config.Hop{"/just/a/path"}), wantError: `ways[w].hops[0]: "/just/a/path" is neither a proxy URL (e.g. socks5://host:1080) nor one of servers`},
		{name: "command", conf: through(config.Hop{"cmd:ssh host nc %h %p"})},
		{name: "shadowsocks", conf: through(config.Hop{"ss://aes-256-gcm:pass@host:8388"})},
		{name: "several_urls", conf: through(config.Hop{"socks5://a:1080", "http://b:8080"})},
		{name: "unknown_opaque_scheme", conf: through(config.Hop{"host:1080"})},
		{name: "second_hop", conf: through(config.Hop{"socks5://a:1080"}, config.Hop{}), wantError: "ways[w].hops[1] has no proxy URL and names no server"},
		{name: "second_url", conf: through(config.Hop{"socks5://a:1080", ""}), wantError: "ways[w].hops[0] has an empty proxy URL"},
		{name: "url_twice", conf: through(config.Hop{"socks5://a:1080", "socks5://a:1080"}), wantError: `ways[w].hops[0] "socks5://a:1080" is listed twice`},
		{name: "no_proxy_not_validated", conf: &config.Config{NoProxy: config.NoProxy{List: []string{"%zz"}, FromEnv: []string{""}, FromFile: []string{"%zz"}}}},
	})
}

// A route that names a way has the hops, routes and dns of that way, those of the ways its own routes name among them.
func TestResolveWays(t *testing.T) {
	conf := parse(t, `
servers: [{name: us, urls: ["socks5://us.example:1080"]}]
dns: {resolvers: [{name: far, servers: [8.8.8.8]}, {name: near, servers: [1.1.1.1]}]}
ways:
# Named before those it names, and after.
- name: auto
  hops: [["socks5://gate.example:1080"]]
  dns: near
  routes:
  - {match: {domain: [a.example]}, forward_way: office}
  - hops: [["socks5://jp.example:1080"]]
    routes: [{match: {domain: [b.example]}, forward_way: home}]
- name: home
  hops: [["socks5://home.example:1080"]]
- name: office
  hops: [[us]]
  dns: far
  routes: [{match: {domain: [c.example]}, forward_way: home}, {action: reject}]
`)
	stored := value.Get(conf.Ways, "auto").Routes[0]
	if err := Resolve(conf); err != nil {
		t.Fatal(err)
	}
	home := config.Way{Hops: []config.Hop{{"socks5://home.example:1080"}}}
	domain := func(name string) config.Match { return config.Match{Kinds: map[string][]string{"domain": {name}}} }
	office := config.Way{Hops: []config.Hop{{"socks5://us.example:1080"}}, DNS: "far", Routes: []config.Route{
		{Match: domain("c.example"), ForwardWay: "home", Hops: home.Hops}, {Action: config.ActionReject},
	}}
	auto := config.Way{Hops: []config.Hop{{"socks5://gate.example:1080"}}, DNS: "near", Routes: []config.Route{
		{Match: domain("a.example"), ForwardWay: "office", Hops: office.Hops, Routes: office.Routes, DNS: "far"},
		{Hops: []config.Hop{{"socks5://jp.example:1080"}}, Routes: []config.Route{{Match: domain("b.example"), ForwardWay: "home", Hops: home.Hops}}},
	}}
	want := []config.Way{testutil.Named("auto", auto), testutil.Named("home", home), testutil.Named("office", office)}
	if !reflect.DeepEqual(conf.Ways, want) {
		t.Fatalf("ways resolved = %+v, want %+v", conf.Ways, want)
	}
	if len(stored.Hops) != 0 {
		t.Errorf("the route resolved in place of a copy: %+v", stored)
	}

	// The hops of a way a route names are in the tree, those nearest to this machine dialled from it.
	type listed struct {
		url    string
		parent int
	}
	var tree []listed
	for _, hop := range ways.Tree(value.Get(conf.Ways, "auto")) {
		tree = append(tree, listed{strings.TrimSuffix(strings.TrimPrefix(hop.Hop[0], "socks5://"), ".example:1080"), hop.Parent})
	}
	if want := []listed{{"gate", -1}, {"us", -1}, {"home", -1}, {"jp", 0}, {"home", -1}}; !reflect.DeepEqual(tree, want) {
		t.Errorf("the hops of the tree = %v, want %v", tree, want)
	}

	// Routes from elsewhere are checked and resolved by the same ways and servers.
	routes, err := ResolveRoutes(conf, []config.Route{{Match: domain("d.example"), ForwardWay: "office"}, {Hops: []config.Hop{{"us"}}, DNS: "gone", Routes: []config.Route{{ForwardWay: "home"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []config.Route{
		{Match: domain("d.example"), ForwardWay: "office", Hops: office.Hops, Routes: office.Routes, DNS: "far"},
		{Hops: []config.Hop{{"socks5://us.example:1080"}}, Routes: []config.Route{{ForwardWay: "home", Hops: home.Hops}}},
	}; !reflect.DeepEqual(routes, want) {
		t.Errorf("ResolveRoutes() = %+v, want %+v", routes, want)
	}
	for _, test := range []struct {
		route config.Route
		want  string
	}{
		{config.Route{ForwardWay: "gone"}, `routes[0].forward_way "gone" is not one of ways`},
		{config.Route{Hops: []config.Hop{{"gone"}}}, `routes[0].hops[0]: "gone" is neither a proxy URL (e.g. socks5://host:1080) nor one of servers`},
		{config.Route{Routes: []config.Route{{Action: "drop"}}}, `routes[0].routes[0].action "drop" is unknown`},
	} {
		if _, err := ResolveRoutes(conf, []config.Route{test.route}); err == nil || err.Error() != test.want {
			t.Errorf("ResolveRoutes(%+v) = %v, want %q", test.route, err, test.want)
		}
	}
}

// TestTooManyRoutes has ways that name each other more than once refused before they are put in place of their names.
func TestTooManyRoutes(t *testing.T) {
	// doubling are n ways, each of which names the next twice.
	doubling := func(n int) []config.Way {
		named := []config.Way{{Name: fmt.Sprintf("w%03d", n), Routes: []config.Route{{Action: config.ActionDirect}}}}
		for i := range n {
			next := fmt.Sprintf("w%03d", i+1)
			named = append(named, config.Way{Name: fmt.Sprintf("w%03d", i), Routes: []config.Route{{ForwardWay: next}, {ForwardWay: next}}})
		}
		return named
	}
	if err := Validate(&config.Config{Ways: doubling(200)}); err == nil || !strings.HasPrefix(err.Error(), "ways[w000].routes, with those of the ways they name, are more than 10000") {
		t.Errorf("Validate() = %v", err)
	}
	conf := &config.Config{Ways: doubling(11)}
	if err := Validate(conf); err != nil {
		t.Fatal(err)
	}
	if err := Resolve(conf); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRoutes(conf, []config.Route{{ForwardWay: "w000"}, {ForwardWay: "w000"}}); err == nil || err.Error() != "routes, with those of the ways they name, are more than 10000" {
		t.Errorf("ResolveRoutes() = %v", err)
	}
	if _, err := ResolveRoutes(conf, []config.Route{{ForwardWay: "w000"}}); err != nil {
		t.Errorf("ResolveRoutes() of one = %v", err)
	}
}

// Servers that name each other more than once still take each URL once, without going round each path to it.
func TestResolveManyServers(t *testing.T) {
	conf := &config.Config{Servers: []config.Server{{Name: "a00", URLs: config.Hop{"socks5://a:1"}}, {Name: "b00", URLs: config.Hop{"socks5://b:1"}}}, Ways: []config.Way{{Name: "w", Hops: []config.Hop{{"a40"}}}}}
	for i := range 40 {
		below := config.Hop{fmt.Sprintf("a%02d", i), fmt.Sprintf("b%02d", i)}
		conf.Servers = append(conf.Servers, config.Server{Name: fmt.Sprintf("a%02d", i+1), URLs: below}, config.Server{Name: fmt.Sprintf("b%02d", i+1), URLs: below})
	}
	if err := Validate(conf); err != nil {
		t.Fatal(err)
	}
	resolved := make(chan struct{})
	go func() { Resolve(conf); close(resolved) }()
	select {
	case <-resolved:
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve() goes round each path through the servers")
	}
	if got, want := value.Get(conf.Ways, "w").Hops, []config.Hop{{"socks5://a:1", "socks5://b:1"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("hops = %v, want %v", got, want)
	}
}

func TestProxyHosts(t *testing.T) {
	conf := &config.Config{
		Ways: []config.Way{
			{Name: "a", Hops: []config.Hop{
				{"socks5://Proxy.Example.com:1080", "http://user:pass@backup.example.net:8080"},
				{"ssh://203.0.113.7:22", "ssh://[2001:db8::1]:22"},
				{"cmd:nc %h %p"},
			}},
			{Name: "b",
				Hops: []config.Hop{{"socks5://proxy.example.com:1081"}},
				// The proxy servers of the routes are among those of the config.
				Routes: []config.Route{{Action: config.ActionDirect}, {Hops: []config.Hop{{"socks5://jp.example:1080"}}, Routes: []config.Route{{Hops: []config.Hop{{"socks5://osaka.example:1080"}}}, {ForwardWay: "a"}}}},
			},
		},
	}
	want := []string{"backup.example.net", "jp.example", "osaka.example", "proxy.example.com"}
	if got := ProxyHosts(conf); !slices.Equal(got, want) {
		t.Fatalf("ProxyHosts = %q, want %q", got, want)
	}
}

// An alias stands for what it names within a list as elsewhere.
func TestHopAliases(t *testing.T) {
	conf, err := config.Parse([]byte("servers:\n- {name: hk, urls: [&hk 'socks5://a:1']}\n- {name: jp, urls: [*hk, 'socks5://b:1']}\n"))
	if want := (config.Hop{"socks5://a:1", "socks5://b:1"}); err != nil || !reflect.DeepEqual(value.Get(conf.Servers, "jp").URLs, want) {
		t.Fatalf("Parse = %+v, %v, want jp %v", conf, err, want)
	}
}
