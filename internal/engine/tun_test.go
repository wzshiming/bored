package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/netflow"

	dnsflow "github.com/wzshiming/netflow/handler/dns"
	"github.com/wzshiming/netflow/netset"

	_ "github.com/wzshiming/permuteproxy/protocols/httpproxy"
	"github.com/wzshiming/socks5"

	systun "github.com/wzshiming/tun"
)

// ttEnableTUN turns the TUN of app on; what becomes of it is for the status to tell.
func ttEnableTUN(test *testing.T, app *testApp) error {
	test.Helper()
	return app.set(test, func(conf *config.Config) { conf.TUN.Enabled = true })
}

// ttTUNRuns tells whether the TUN of status is up on a device of a capturetest.TUNOpener.
func ttTUNRuns(status entry.Status) bool {
	rule := ttRule(status, sections.EntryTUN)
	return rule.Running && rule.Tun == capturetest.Interface && rule.Error == ""
}

// ttRuleStats are the statistics of the rule called name of app.
func ttRuleStats(test *testing.T, app *testApp, name string) metrics.Stats {
	test.Helper()
	for _, rule := range gather(test, app.metrics).Rules {
		if rule.Name == name {
			return rule.Stats
		}
	}
	test.Fatalf("no statistics of %q", name)
	return metrics.Stats{}
}

// TestFingerprintsTellWhatAChangeConcerns checks what each change of the configuration concerns of the proxies, the
// forwards and the captures that run before and after it, and which of these it restarts: a capture for the settings of its
// device or its packet filter alone.
func TestFingerprintsTellWhatAChangeConcerns(test *testing.T) {
	type change = func(*config.Config)
	newConfig := func(changes ...change) *config.Config {
		conf := &config.Config{
			Proxies: []config.Proxy{
				testutil.Named("alpha", ttHTTPProxy(1080, "one")),
				testutil.Named("beta", ttHTTPProxy(1081, "")),
				{Name: "off", Enabled: new(false), Listen: ttLoopback(1082)},
			},
			Forwards: []config.Forward{{Name: "database", Listen: ttLoopback(15432), Forward: "10.0.0.5:5432"}},
			Ways: []config.Way{
				{Name: "one", Hops: []config.Hop{{"socks5://one.example:1080"}}},
				{Name: "two", Hops: []config.Hop{{"socks5://two.example:1080"}}},
			},
			NoProxy: config.NoProxy{List: []string{"10.0.0.0/8"}},
		}
		for _, apply := range changes {
			apply(conf)
		}
		return conf
	}
	tunOn := func(c *config.Config) { c.TUN.Enabled = true }
	tproxyOn := func(c *config.Config) { c.TPROXY.Enabled = true }
	noProxy := func(c *config.Config) { c.NoProxy.List = []string{"192.0.2.0/24"} }
	answered := func(c *config.Config) { c.DNS = defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53:53"}}) }
	// The default resolver, without hosts and with them.
	named := func(c *config.Config) { c.DNS = defaultOf(config.Resolver{}) }
	hosts := func(c *config.Config) {
		c.DNS = defaultOf(config.Resolver{Hosts: map[string][]string{"nas.lan": {"10.0.0.2"}}, SystemHosts: true})
	}
	fakeIP := func(c *config.Config) { c.DNS.FakeIP.Enabled = true }
	ip := func(c *config.Config) { c.IP = config.IP{IPv6: config.Switch{Enabled: new(false)}} }
	direct := func(c *config.Config) { c.UDP = config.UDP{Mode: config.UDPModeDirect} }
	mtu := func(c *config.Config) { c.TUN.MTU = 1400 }
	backend := func(c *config.Config) { c.TPROXY.Backend = config.BackendNFTables }
	tunRules := func(c *config.Config) { c.TUN.Rules = []string{"tcp"} }
	tproxyRules := func(c *config.Config) { c.TPROXY.Rules = []string{"tcp"} }
	tunWay := func(name string) change { return func(c *config.Config) { c.TUN.ForwardWay = name } }
	wayOne := func(c *config.Config) {
		testutil.Put(&c.Ways, "one", config.Way{Hops: []config.Hop{{"http://one.example:8080"}}})
	}
	resolves := func(c *config.Config) {
		answered(c)
		testutil.Put(&c.Ways, "resolved", config.Way{Hops: []config.Hop{{"http://one.example:8080"}}, DNS: c.DNS.Default})
		c.Forwards[0].ForwardWay = "resolved"
	}
	list := func(changes ...change) []change { return changes }
	others := []string{"alpha", "beta", "database"}
	for _, scenario := range []struct {
		name string
		// before are the changes that make the configuration of before, and after those it is then given.
		before, after []change
		// changed are the entries whose fingerprints change, and restarts tells that they start anew.
		changed  []string
		restarts bool
	}{
		{name: "off: no_proxy", after: list(noProxy), changed: []string{"alpha", "beta"}},
		{name: "off: capture settings", after: list(mtu, backend, tunWay("two"))},
		{name: "off: dns", after: list(answered)},
		{name: "off: fake IP", after: list(fakeIP)},
		{name: "off: ip", after: list(ip)},
		{name: "off: udp", after: list(direct), changed: []string{"alpha", "beta"}},
		{name: "off: a way", after: list(wayOne), changed: []string{"alpha"}},
		{name: "turn the TUN on", after: list(tunOn), changed: others},
		// The bypass of everything follows the routes of the TUN, which take no_proxy in place: only what shunts by it, or
		// asks its resolvers past it, changes.
		{name: "tun: no_proxy", before: list(tunOn), after: list(noProxy), changed: []string{"alpha", "beta", "tun"}},
		// The queries of a way, those of a forward included, go past what no_proxy names.
		{name: "tun: no_proxy with a way that resolves", before: list(tunOn, resolves), after: list(noProxy), changed: append([]string{"tun"}, others...)},
		{name: "tun: udp", before: list(tunOn), after: list(direct), changed: []string{"alpha", "beta", "tun"}},
		{name: "tun: settings", before: list(tunOn), after: list(mtu), changed: []string{"tun"}, restarts: true},
		{name: "tun: stack", before: list(tunOn), after: list(func(c *config.Config) { c.TUN.Stack = config.StackGVisor }), changed: []string{"tun"}, restarts: true},
		// The empty stack is system: naming it changes nothing.
		{name: "tun: default stack named", before: list(tunOn), after: list(func(c *config.Config) { c.TUN.Stack = config.StackSystem })},
		// The rules change in the TUN that runs.
		{name: "tun: rules", before: list(tunOn), after: list(tunRules)},
		{name: "tun: another way", before: list(tunOn, tunWay("one")), after: list(tunWay("two")), changed: []string{"tun"}},
		{name: "tun: its way", before: list(tunOn, tunWay("one")), after: list(wayOne), changed: []string{"alpha", "tun"}},
		{name: "tun: dns", before: list(tunOn), after: list(answered), changed: []string{"tun"}},
		{name: "tun: fake IP", before: list(tunOn), after: list(fakeIP), changed: []string{"tun"}},
		// The hosts change by themselves.
		{name: "tun: hosts", before: list(tunOn, named), after: list(hosts)},
		{name: "tun: ip", before: list(tunOn), after: list(ip), changed: []string{"tun"}},
		{name: "tun: tproxy settings", before: list(tunOn), after: list(backend)},
		{name: "turn TPROXY on", after: list(tproxyOn), changed: others},
		// Whichever runs, the dials escape it: one in the place of another, or beside it, changes nothing else.
		{name: "tun to tproxy", before: list(tunOn), after: list(tproxyOn, func(c *config.Config) { c.TUN.Enabled = false })},
		{name: "tproxy: settings", before: list(tproxyOn), after: list(backend), changed: []string{"tproxy"}, restarts: true},
		{name: "tproxy: rules", before: list(tproxyOn), after: list(tproxyRules)},
		{name: "tproxy: another way", before: list(tproxyOn), after: list(func(c *config.Config) { c.TPROXY.ForwardWay = "one" }), changed: []string{"tproxy"}},
		{name: "tproxy: dns", before: list(tproxyOn), after: list(answered), changed: []string{"tproxy"}},
		{name: "tproxy: hosts", before: list(tproxyOn, named), after: list(hosts)},
		{name: "tproxy: ip", before: list(tproxyOn), after: list(ip), changed: []string{"tproxy"}},
		// Side by side, each changes for its own settings alone.
		{name: "both: TPROXY beside the TUN", before: list(tunOn), after: list(tproxyOn)},
		{name: "both: tun settings", before: list(tunOn, tproxyOn), after: list(mtu), changed: []string{"tun"}, restarts: true},
		{name: "both: tproxy settings", before: list(tunOn, tproxyOn), after: list(backend), changed: []string{"tproxy"}, restarts: true},
		{name: "both: dns", before: list(tunOn, tproxyOn), after: list(answered), changed: []string{"tun", "tproxy"}},
		{name: "both: dns of the TUN", before: list(tunOn, tproxyOn, answered), after: list(func(c *config.Config) {
			testutil.Put(&c.DNS.Resolvers, "lan", config.Resolver{Servers: []string{"tcp://192.0.2.54:53"}})
			c.TUN.DNS = "lan"
		}), changed: []string{"tun"}},
	} {
		prints := func(changes ...change) (restarts, all map[string]string) {
			conf := newConfig(changes...)
			restarts, all = printsFor(test, conf, conf.NoProxy.List...)
			for name, print := range restarts {
				all[name] += print
			}
			want := slices.Clone(others)
			if conf.TPROXY.Enabled {
				want = append(want, sections.EntryTPROXY)
			}
			if conf.TUN.Enabled {
				want = append(want, sections.EntryTUN)
			}
			if names := slices.Sorted(maps.Keys(all)); !slices.Equal(names, want) {
				test.Fatalf("%s: fingerprints of %v, want %v", scenario.name, names, want)
			}
			return restarts, all
		}
		restarts, all := prints(scenario.before...)
		restartsAfter, allAfter := prints(slices.Concat(scenario.before, scenario.after)...)
		for name := range all {
			if _, ok := allAfter[name]; !ok {
				continue
			}
			concerned := slices.Contains(scenario.changed, name)
			if changed := all[name] != allAfter[name]; changed != concerned {
				test.Errorf("%s: %q changed = %v, want those of %v changed", scenario.name, name, changed, scenario.changed)
			}
			if restarted := restarts[name] != restartsAfter[name]; restarted != (concerned && scenario.restarts) {
				test.Errorf("%s: %q restarts = %v, want %v", scenario.name, name, restarted, concerned && scenario.restarts)
			}
		}
	}
}

func TestTUNOpensDevice(test *testing.T) {
	target := ttHTTPTarget(test)
	configured := []netip.Prefix{netip.MustParsePrefix("100.64.9.1/30")}
	for _, scenario := range []struct {
		name    string
		noProxy []string
		tun     config.TUN
		want    systun.Config
	}{
		// tun's unroutable blocks stay off the TUN beside the no_proxy IPs without its hostname and its malformed CIDR, and NAT64 on it.
		{
			name:    "defaults",
			noProxy: []string{"10.0.0.0/8", "192.0.2.7", "2001:db8::/32", "3fff::9", "example.invalid", "10.1.2.3/33"},
			want: systun.Config{
				Name: ttTUNName, Addresses: ttTUNAddresses, MTU: ttTUNMTU,
				Routes: ttTUNRoutes(ttTUNAddresses, "10.0.0.0/8", "192.0.2.7/32", "2001:db8::/32", "3fff::9/128"),
			},
		},
		// The configured rules replace the defaults, the first letting the overlay networks through:
		// the TUN routes the IPv4 of its address but the overlay networks and the networks the next rule lets through,
		// office's and no_proxy's.
		{
			name:    "configured with the overlay networks",
			noProxy: []string{"10.0.0.0/8"},
			tun:     ttConfiguredTUNPastOverlays,
			want: systun.Config{
				Name: "tt-tun", Addresses: configured, MTU: 1400,
				Routes: systun.DefaultRoutes(configured).Difference(ttWide(
					netip.MustParsePrefix("100.64.0.0/10"),
					netip.MustParsePrefix("203.0.113.0/24"),
					netip.MustParsePrefix("192.0.2.9/32"),
					netip.MustParsePrefix("10.0.0.0/8"),
				)).Prefixes(),
				Linux: systun.LinuxConfig{StrictRoutes: true},
			},
		},
		// The overlay networks, which these rules do not leave out, are routed.
		{
			name:    "configured",
			noProxy: []string{"10.0.0.0/8"},
			tun:     ttConfiguredTUN,
			want: systun.Config{
				Name: "tt-tun", Addresses: configured, MTU: 1400,
				Routes: systun.DefaultRoutes(configured).Difference(ttWide(
					netip.MustParsePrefix("203.0.113.0/24"),
					netip.MustParsePrefix("192.0.2.9/32"),
					netip.MustParsePrefix("10.0.0.0/8"),
				)).Prefixes(),
				Linux: systun.LinuxConfig{StrictRoutes: true},
			},
		},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			opener := &capturetest.TUNOpener{}
			app, recorder := ttNewTUNApp(test, &config.Config{
				NoProxy: config.NoProxy{List: scenario.noProxy},
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, ""))},
				TUN:     scenario.tun,
			}, opener)
			if status := ttStart(test, app); len(status.Rules) != 2 {
				test.Fatalf("status = %+v at launch, want the proxies alone", status.Rules)
			}
			if captures, _ := recorder.recorded(); opener.Calls() != 0 || len(captures) != 0 {
				test.Fatalf("launch opened %d TUNs and planned %d bypasses, want none", opener.Calls(), len(captures))
			}
			if err := ttEnableTUN(test, app); err != nil {
				test.Fatal(err)
			}
			status := ttWaitStatus(test, app, func(status entry.Status) bool {
				return ttTUNRuns(status) && ttRule(status, "alpha").Running && ttRule(status, "beta").Running
			})
			alpha := ttRule(status, "alpha")
			if _, _, err := net.SplitHostPort(alpha.Address); err != nil || len(status.Rules) != 3 {
				test.Fatalf("status = %+v, want alpha's http listener, beta's and the TUN", status.Rules)
			}
			if calls := opener.Calls(); calls != 1 {
				test.Fatalf("open calls = %d, want 1", calls)
			}
			if got := opener.Request(0); !reflect.DeepEqual(got, scenario.want) {
				test.Fatalf("opened TUN with %+v, want %+v", got, scenario.want)
			}
			// The status tells the interface of the TUN, which has no address, and the address of the others.
			for _, rule := range status.Rules {
				data, err := json.Marshal(rule)
				if err != nil {
					test.Fatal(err)
				}
				var object map[string]any
				if err := json.Unmarshal(data, &object); err != nil {
					test.Fatal(err)
				}
				device, onDevice := object["tun"]
				_, listens := object["address"]
				if isTUN := rule.Name == sections.EntryTUN; onDevice != isTUN || isTUN && (device != capturetest.Interface || object["kind"] != "tun") || listens == isTUN {
					test.Fatalf("rule %q JSON = %s, want the interface of the TUN alone, and the address of the others", rule.Name, data)
				}
			}
			// The proxies' own connections leave outside the TUN's routes.
			if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: alpha.Address}, target.URL); err != nil || code != http.StatusOK {
				test.Fatalf("request through the proxy = %d, %v; want 200", code, err)
			}
			captures, dialed := recorder.recorded()
			if len(captures) == 0 || slices.ContainsFunc(captures, func(capture []netip.Prefix) bool { return !slices.Equal(capture, scenario.want.Routes) }) {
				test.Fatalf("bypassed routes = %v, want calls with %v only", captures, scenario.want.Routes)
			}
			if !slices.Contains(dialed, target.Listener.Addr().String()) {
				test.Fatalf("bypass dialer connected to %q, want the proxied target %s", dialed, target.Listener.Addr())
			}
		})
	}
}

// TestTUNTakesAnotherWayOrTurnsOff changes the way of a TUN that runs, which it takes as it runs, or turns it off.
func TestTUNTakesAnotherWayOrTurnsOff(test *testing.T) {
	for _, next := range []string{"", "two"} {
		test.Run(cmp.Or(next, "off"), func(test *testing.T) {
			opener := &capturetest.TUNOpener{}
			app, _ := ttNewTUNApp(test, &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, "one"))},
				TUN:     config.TUN{ForwardWay: "one"},
				Ways: []config.Way{
					{Name: "one", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}},
					{Name: "two", Hops: []config.Hop{{"socks5://127.0.0.1:2"}}},
				},
			}, opener)
			ttStart(test, app)
			if err := ttEnableTUN(test, app); err != nil {
				test.Fatal(err)
			}
			ttWaitStatus(test, app, ttTUNRuns)
			before := ttRuntimes(app)
			if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled, conf.TUN.ForwardWay = next != "", next }); err != nil {
				test.Fatal(err)
			}
			status := ttWaitStatus(test, app, func(status entry.Status) bool {
				return ttRule(status, "alpha").Running && ttRule(status, "beta").Running && ttTUNRuns(status) == (next != "")
			})
			after := ttRuntimes(app)
			if next == "" {
				ttWaitUntil(test, "the device to close", opener.Device(0).Closed)
				if calls := opener.Calls(); calls != 1 || len(status.Rules) != 2 {
					test.Fatalf("open calls = %d, status = %+v; want the TUN gone", calls, status.Rules)
				}
				return
			}
			if calls := opener.Calls(); calls != 1 || opener.Device(0).Closed() {
				test.Fatalf("open calls = %d, want the device kept with the other way", calls)
			}
			if after["alpha"] != before["alpha"] || after["beta"] != before["beta"] {
				test.Fatal("the proxies restarted with the way of the TUN")
			}
		})
	}
}

// TestTUNOpenFailureStopsTheTUNAlone has the TUN fail to open, for a reason that trying again does not help: it stays
// stopped with its error until it is turned off or the config is applied again, and the proxy serves all the while.
func TestTUNOpenFailureStopsTheTUNAlone(test *testing.T) {
	target := ttHTTPTarget(test)
	for _, scenario := range []struct {
		name           string
		err            error
		want, unwanted string
		// off turns the TUN off to recover, rather than applying the config again; calls is then the opens.
		off   bool
		calls int
	}{
		{name: "denied, then off", err: fmt.Errorf("tt helper: %w", capture.ErrDenied), want: "TUN denied; apply the config again to retry", unwanted: "TUN unavailable; apply the config again to retry", off: true, calls: 1},
		{name: "unsupported, then applied again", err: errors.ErrUnsupported, want: "TUN unavailable; apply the config again to retry", unwanted: "TUN denied; apply the config again to retry", calls: 2},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			opener := &capturetest.TUNOpener{Err: scenario.err}
			app, _ := ttNewTUNApp(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}, opener)
			ttStart(test, app)
			stopped := func(when string) {
				test.Helper()
				status := app.Status()
				rule := ttRule(status, sections.EntryTUN)
				if rule.Running || rule.Attempt != 0 || rule.Tun != "" || !strings.HasPrefix(rule.Error, scenario.want+": ") ||
					strings.Contains(rule.Error, scenario.unwanted) || !strings.Contains(rule.Error, scenario.err.Error()) {
					test.Fatalf("%s: status = %+v, want the TUN stopped at attempt 0 with %q and the cause %q", when, rule, scenario.want+": ", scenario.err)
				}
				alpha := ttRule(status, "alpha")
				if !alpha.Running || alpha.Error != "" {
					test.Fatalf("%s: status = %+v, want the proxy running", when, alpha)
				}
				if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: alpha.Address}, target.URL); err != nil || code != http.StatusOK {
					test.Fatalf("%s: request through the proxy = %d, %v; want 200", when, code, err)
				}
			}
			if err := ttEnableTUN(test, app); !errors.Is(err, scenario.err) || !strings.HasPrefix(err.Error(), "tun: ") {
				test.Fatalf("turning the TUN on = %v, want the failure of tun", err)
			}
			stopped("after the failure")
			time.Sleep(300 * time.Millisecond)
			if calls := opener.Calls(); calls != 1 {
				test.Fatalf("open calls = %d, want 1 with no retry", calls)
			}
			stopped("after a while")
			for _, rule := range app.entries.Rules() {
				if rule.Name == sections.EntryTUN && (rule.Running || rule.Attempt != 0 || !errors.Is(rule.Err, scenario.err)) {
					test.Fatalf("snapshot = %+v, want the TUN shown stopped with its error", rule)
				}
			}

			if scenario.off {
				if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled = false }); err != nil {
					test.Fatal(err)
				}
				if status := app.Status(); len(status.Rules) != 1 || !status.Rules[0].Running {
					test.Fatalf("status with the TUN off = %+v, want the proxy alone running", status.Rules)
				}
			} else {
				if err := app.Reload(); !errors.Is(err, scenario.err) {
					test.Fatalf("applying the config again = %v, want the failure again", err)
				}
				stopped("applied again")
			}
			time.Sleep(300 * time.Millisecond)
			if calls := opener.Calls(); calls != scenario.calls {
				test.Fatalf("open calls = %d, want %d", calls, scenario.calls)
			}
		})
	}
}

// TestInvalidConfigLeavesTheTUNAsItIs applies configs that are refused, whether the TUN runs or not: nothing changes,
// nor does it once the config is as before again.
func TestInvalidConfigLeavesTheTUNAsItIs(test *testing.T) {
	for _, on := range []bool{false, true} {
		for _, invalid := range []struct{ name, text string }{
			{name: "no YAML", text: "proxies: ["},
			{name: "a way there is none of", text: "tun: {enabled: true, forward_way: gone}"},
			{name: "an unknown key", text: "capture: {mode: tun, rule: alpha}"},
		} {
			test.Run(fmt.Sprintf("%s, on %v", invalid.name, on), func(test *testing.T) {
				conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: config.TUN{Enabled: on}}
				opener := &capturetest.TUNOpener{}
				app, _ := ttNewTUNApp(test, conf, opener)
				ttStart(test, app)
				before := ttRuntimes(app)
				calls := 0
				if on {
					ttWaitStatus(test, app, ttTUNRuns)
					calls = 1
				}
				kept := func(when string) {
					test.Helper()
					status := app.Status()
					if opened := opener.Calls(); opened != calls || on && opener.Device(0).Closed() || ttTUNRuns(status) != on || !ttRule(status, "alpha").Running {
						test.Fatalf("%s: open calls = %d, status = %+v; want everything kept", when, opened, status.Rules)
					}
					if after := ttRuntimes(app); !maps.Equal(after, before) {
						test.Fatalf("%s: runtimes %v, want %v kept", when, after, before)
					}
				}
				if err := app.store.SaveRaw([]byte(invalid.text)); err != nil {
					test.Fatal(err)
				}
				if err := app.Reload(); err == nil {
					test.Fatalf("the config %q was applied", invalid.text)
				}
				kept("the invalid config")
				ttSaveAndReload(test, app, conf)
				time.Sleep(300 * time.Millisecond)
				kept("the config of before")
			})
		}
	}
}

func TestTUNCarriesUDPByItsWay(test *testing.T) {
	for _, scenario := range []struct {
		name    string
		way     bool
		udp     config.UDP
		noProxy []string
		// associations are the destinations each way association carried, sorted.
		associations []int
		// direct counts the sockets opened on the physical interface: sessions sent directly and way relay sockets.
		direct  int
		blocked bool
	}{
		{name: "no way", direct: 1},
		{name: "socks5 way", way: true, associations: []int{2}, direct: 1},
		{name: "socks5 way, symmetric", way: true, udp: config.UDP{NAT: config.UDPNATSymmetric}, associations: []int{1, 1}, direct: 2},
		{name: "socks5 way, no_proxy IP:port", way: true, noProxy: []string{"192.0.2.1:53"}, associations: []int{1, 1}, direct: 2},
		{name: "socks5 way, no_proxy IP:port, full cone", way: true, udp: config.UDP{NAT: config.UDPNATFullCone}, noProxy: []string{"192.0.2.1:53"}, associations: []int{2}, direct: 1},
		{name: "socks5 way, no_proxy domain", way: true, noProxy: []string{"example.com"}, associations: []int{2}, direct: 1},
		{name: "socks5 way, no_proxy wildcard", way: true, noProxy: []string{"*"}},
		{name: "socks5 way, direct", way: true, udp: config.UDP{Mode: config.UDPModeDirect}, direct: 1},
		{name: "socks5 way, block", way: true, udp: config.UDP{Mode: config.UDPModeBlock}, blocked: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			envShuntSetenv(test, "", "")
			way := startWaySOCKS5(test, "", "")
			conf := &config.Config{
				NoProxy: config.NoProxy{List: scenario.noProxy}, UDP: scenario.udp,
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
				Ways:    []config.Way{{Name: "socks", Hops: []config.Hop{{"socks5://" + way.address}}}},
			}
			if scenario.way {
				conf.TUN.ForwardWay = "socks"
			}
			app, opts := ttSelectTUNOptions(test, conf)
			client := &net.UDPAddr{IP: net.IPv4(198, 18, 0, 2), Port: 50000}
			conn, err := opts.ListenConfig.ListenPacket(netflow.WithClientAddr(context.Background(), client), "udp4", ":0")
			if scenario.blocked {
				if err == nil {
					conn.Close()
					test.Fatal("the TUN's UDP session opened, want it blocked")
				}
				return
			}
			if err != nil {
				test.Fatal(err)
			}
			test.Cleanup(func() { conn.Close() })
			assertFullCone(test, conn)
			var carried []int
			for _, association := range way.recorded() {
				carried = append(carried, len(association.sent()))
			}
			slices.Sort(carried)
			if !slices.Equal(carried, scenario.associations) || app.bypassed.opened() != scenario.direct {
				test.Fatalf("way associations carried %v destinations and %d sockets opened directly, want %v and %d", carried, app.bypassed.opened(), scenario.associations, scenario.direct)
			}
		})
	}
}

func TestTUNTakesTheUDPDNSAndIPSettings(test *testing.T) {
	for _, scenario := range []struct {
		name      string
		globalUDP config.UDP
		globalDNS config.DNS
		globalIP  config.IP
		// tunDNS names the resolver the TUN answers by.
		tunDNS         string
		udpIdle        time.Duration
		dns            capture.DNS
		noIPv4, noIPv6 bool
		// hosts are the addresses the hosts the TUN answers by give nas.lan, none when they map it not.
		hosts []string
	}{
		{name: "absent"},
		{name: "hosts", globalDNS: defaultOf(config.Resolver{Hosts: map[string][]string{"nas.lan": {"10.0.0.2"}}}), hosts: []string{"10.0.0.2"}},
		{name: "tcp", globalUDP: config.UDP{Idle: config.Duration(120 * time.Second)}, globalDNS: defaultOf(config.Resolver{Servers: []string{"tcp://1.1.1.1:53"}, Idle: config.Duration(30 * time.Second)}), udpIdle: 120 * time.Second, dns: capture.DNS{Servers: []dnsflow.Upstream{{Network: "tcp", Address: "1.1.1.1:53"}}, Idle: 30 * time.Second}},
		{
			name:      "servers",
			globalDNS: defaultOf(config.Resolver{Servers: []string{"1.1.1.1:53", "tcp://[2606:4700::1111]", "tls://dns.google", "tls://1.1.1.1:8853?sni=cloudflare-dns.com"}}),
			dns: capture.DNS{Servers: []dnsflow.Upstream{
				{Network: "udp", Address: "1.1.1.1:53"},
				{Network: "tcp", Address: "[2606:4700::1111]:53"},
				{Network: "tcp", Address: "dns.google:853", TLS: true, ServerName: "dns.google"},
				{Network: "tcp", Address: "1.1.1.1:8853", TLS: true, ServerName: "cloudflare-dns.com"},
			}},
		},
		{
			// The captured queries are answered by the resolver tun.dns names, its servers and idle in place of the default's.
			name: "capture",
			globalDNS: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "d", Servers: []string{"1.1.1.1:53"}, Idle: config.Duration(30 * time.Second)},
				{Name: "lan", Servers: []string{"tcp://192.0.2.53"}, Idle: config.Duration(7 * time.Second)},
			}},
			tunDNS: "lan",
			dns:    capture.DNS{Servers: []dnsflow.Upstream{{Network: "tcp", Address: "192.0.2.53:53"}}, Idle: 7 * time.Second},
		},
		{
			// The TUN answers by the hosts of its resolver, not those of the default one.
			name: "hosts of the resolver of the TUN",
			globalDNS: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "d", Hosts: map[string][]string{"nas.lan": {"10.0.0.2"}}},
				{Name: "lan", Servers: []string{"tcp://192.0.2.53"}, Hosts: map[string][]string{"nas.lan": {"10.0.0.9"}}},
			}},
			tunDNS: "lan",
			dns:    capture.DNS{Servers: []dnsflow.Upstream{{Network: "tcp", Address: "192.0.2.53:53"}}},
			hosts:  []string{"10.0.0.9"},
		},
		{
			// The TUN that names no resolver answers by the default one.
			name: "capture default",
			globalDNS: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "lan", Servers: []string{"tcp://192.0.2.53"}},
				{Name: "d", Servers: []string{"1.1.1.1:53"}},
			}},
			dns: capture.DNS{Servers: []dnsflow.Upstream{{Network: "udp", Address: "1.1.1.1:53"}}},
		},
		{name: "no IPv6", globalIP: config.IP{IPv6: config.Switch{Enabled: new(false)}}, noIPv6: true},
		{name: "no IPv4", globalDNS: defaultOf(config.Resolver{Servers: []string{"tcp://[2606:4700::1111]:53"}}), globalIP: config.IP{IPv4: config.Switch{Enabled: new(false)}}, dns: capture.DNS{Servers: []dnsflow.Upstream{{Network: "tcp", Address: "[2606:4700::1111]:53"}}}, noIPv4: true},
		{name: "udp direct", globalUDP: config.UDP{Mode: config.UDPModeDirect}},
		{name: "udp block", globalUDP: config.UDP{Mode: config.UDPModeBlock}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			_, opts := ttSelectTUNOptions(test, &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, UDP: scenario.globalUDP, DNS: scenario.globalDNS,
				TUN: config.TUN{DNS: scenario.tunDNS}, IP: scenario.globalIP,
			})
			// The servers the rules let through are asked directly, off the TUN.
			if opts.DNS.Direct == nil || opts.DNS.DirectDialer == nil || opts.DNS.DirectListenConfig == nil || opts.Direct == nil {
				test.Fatalf("TUN served with DNS %+v and Direct %v, want the servers and the flows the rules let through relayed directly", opts.DNS, opts.Direct)
			}
			opts.DNS.Direct, opts.DNS.DirectDialer, opts.DNS.DirectListenConfig = nil, nil, nil
			// The hosts are those of the moment, which the reloads change in place.
			if opts.DNS.Hosts == nil {
				test.Fatal("TUN served without the hosts")
			}
			var hosts []string
			if source := opts.DNS.Hosts(); source != nil {
				addrs, _ := source.Lookup("nas.lan")
				for _, addr := range addrs {
					hosts = append(hosts, addr.String())
				}
			}
			if !slices.Equal(hosts, scenario.hosts) {
				test.Fatalf("the hosts of the TUN map nas.lan to %v, want %v", hosts, scenario.hosts)
			}
			opts.DNS.Hosts = nil
			if rules, sets := tun.PlanOf(config.TUN{}, capture.Facts{}).Decide(); !reflect.DeepEqual(opts.Rules, rules) || !reflect.DeepEqual(opts.Sets, sets) {
				test.Fatalf("TUN served with rules %v and sets %v, want the default rules %v", opts.Rules, opts.Sets, rules)
			}
			if opts.UDPIdle != scenario.udpIdle || !reflect.DeepEqual(opts.DNS, scenario.dns) || opts.NoIPv4 != scenario.noIPv4 || opts.NoIPv6 != scenario.noIPv6 {
				test.Fatalf("TUN served with UDP idle %v, DNS %+v and no IPv4 %v, IPv6 %v, want %v, %+v, %v and %v", opts.UDPIdle, opts.DNS, opts.NoIPv4, opts.NoIPv6, scenario.udpIdle, scenario.dns, scenario.noIPv4, scenario.noIPv6)
			}
		})
	}
}

func TestTUNTakesRulesOfItsOwnAsTheyAre(test *testing.T) {
	// Rules of its own that do not pass the reserved blocks, which hold the overlay networks.
	own := config.TUN{Rules: []string{"tcp", "udp"}}
	conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: own}
	app, opts := ttSelectTUNOptions(test, conf)
	if rules, sets := tun.PlanOf(own, capture.Facts{}).Decide(); !reflect.DeepEqual(opts.Rules, rules) || !reflect.DeepEqual(opts.Sets, sets) || len(rules) != 2 {
		test.Fatalf("TUN served with rules %v and sets %v, want its own rules %v alone", opts.Rules, opts.Sets, rules)
	}
	if routes := netset.PrefixesOf(opts.Config.Routes...); !routes.Contains(netip.MustParseAddr("100.100.100.100")) {
		test.Fatalf("the TUN leaves the overlay networks out of its routes %v", opts.Config.Routes)
	}
	if routes := tun.PlanOf(own, ttFacts(app)).Routes(); !routes.Contains(netip.MustParseAddr("100.100.100.100")) {
		test.Fatalf("the plan of the last reload routes %v, which leave the overlay networks out", routes.Prefixes())
	}
}

// ttFacts are the facts of the configuration app applied last.
func ttFacts(app *testApp) capture.Facts {
	app.applyMu.Lock()
	defer app.applyMu.Unlock()
	conf := app.applied.Load()
	return app.assemble(conf, conf).facts
}

// ttConfiguredTUN is a TUN of settings and rules of its own, whose IPv4 address lies in the overlay networks.
var ttConfiguredTUN = config.TUN{
	Name:         "tt-tun",
	Addresses:    []string{"100.64.9.1/30"},
	MTU:          1400,
	Rules:        []string{"pass->@office,@no_proxy", "reject:quic", "tcp", "udp"},
	Sets:         []config.NetworkSet{{Name: "office", Networks: []string{"203.0.113.0/24", "192.0.2.9"}}},
	StrictRoutes: true,
}

// ttConfiguredTUNPastOverlays is ttConfiguredTUN whose rules let the overlay networks, as those of Tailscale, through
// first.
var ttConfiguredTUNPastOverlays = func() config.TUN {
	t := ttConfiguredTUN
	t.Rules = append([]string{"pass->@overlay"}, t.Rules...)
	t.Sets = append([]config.NetworkSet{{Name: "overlay", Networks: []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}}}, t.Sets...)
	return t
}()

func TestTUNRelaysDNSOverTCPByItsWayWhateverTheUDPMode(test *testing.T) {
	for _, udpMode := range []string{config.UDPModeDirect, config.UDPModeBlock} {
		test.Run(udpMode+" udp", func(test *testing.T) {
			envShuntSetenv(test, "", "")
			dials := make(chan dialed, 1)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				test.Fatal(err)
			}
			test.Cleanup(func() { listener.Close() })
			way := socks5.NewServer()
			way.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
				select {
				case dials <- dialed{network: network, address: address}:
				default:
				}
				return nil, errors.New("tt refused")
			}
			go way.Serve(listener)
			_, opts := ttSelectTUNOptions(test, &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
				TUN:     config.TUN{ForwardWay: "socks"},
				Ways:    []config.Way{{Name: "socks", Hops: []config.Hop{{"socks5://" + listener.Addr().String()}}}},
				UDP:     config.UDP{Mode: udpMode},
			})
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				capture.Handler(opts).ServeFlow(ctx, ttTyped(ttNewDNSFlow("8.8.8.8:53")))
			}()
			defer func() {
				cancel()
				<-done
			}()
			select {
			case got := <-dials:
				if want := (dialed{network: "tcp", address: "8.8.8.8:53"}); got != want {
					test.Fatalf("the way of the TUN dialed %+v, want %+v", got, want)
				}
			case <-time.After(ttWait):
				test.Fatalf("the TUN's DNS query never reached its way within %v, want it over TCP", ttWait)
			}
		})
	}
}

func TestTUNServesTheConfiguredStack(test *testing.T) {
	for _, scenario := range []struct {
		stack string
		want  systun.Stack
	}{
		{stack: "", want: systun.StackSystem},
		{stack: config.StackGVisor, want: systun.StackGVisor},
		{stack: config.StackSystem, want: systun.StackSystem},
		{stack: config.StackMixed, want: systun.StackMixed},
	} {
		test.Run(cmp.Or(scenario.stack, "default"), func(test *testing.T) {
			_, opts := ttSelectTUNOptions(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: config.TUN{Stack: scenario.stack}})
			if opts.Stack != scenario.want {
				test.Fatalf("served the TUN with stack %q, want %q", opts.Stack, scenario.want)
			}
		})
	}
}

func TestTUNCountsATCPFlowAsItsOwn(test *testing.T) {
	target := startEchoServer(test)
	app, opts := ttSelectTUNOptions(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}})
	client, accepted := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(ttWait)); err != nil {
		test.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		capture.Handler(opts).ServeFlow(ctx, ttTyped(&ttTCPFlow{target: netip.MustParseAddrPort(target.Addr().String()), conn: accepted}))
	}()
	if _, err := io.WriteString(client, "ping"); err != nil {
		test.Fatalf("write to the TUN's TCP flow: %v", err)
	}
	if _, err := io.ReadFull(client, make([]byte, len("ping"))); err != nil {
		test.Fatalf("read the echo of the TUN's TCP flow: %v", err)
	}
	if stats := ttRuleStats(test, app, sections.EntryTUN); stats.Total != 1 || stats.Active != 1 {
		test.Fatalf("the TUN's own stats with the TUN's TCP flow open = %+v, want total 1 and active 1", stats)
	}
	client.Close()
	select {
	case <-done:
	case <-time.After(ttWait):
		test.Fatalf("the TUN's TCP flow still served %v after its client closed", ttWait)
	}
	if stats := ttRuleStats(test, app, sections.EntryTUN); stats.Total != 1 || stats.Active != 0 || stats.Up == 0 || stats.Down == 0 {
		test.Fatalf("the TUN's own stats after the TUN's TCP flow closed = %+v, want total 1, active 0 and bytes both ways", stats)
	}
	if stats := ttRuleStats(test, app, "alpha"); stats.Total != 0 || stats.Up != 0 {
		test.Fatalf("the proxy's stats = %+v, want the TUN's flow counted on the TUN alone", stats)
	}
}

func TestTUNCountsAUDPSessionOnceAsItsOwn(test *testing.T) {
	app, opts := ttSelectTUNOptions(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}, &ttEchoSockets{})
	flow := ttNewUDPFlow("192.0.2.1:443", "192.0.2.2:443")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		capture.Handler(opts).ServeFlow(ctx, ttTyped(flow))
	}()
	for range len(flow.targets) {
		select {
		case <-flow.replies:
		case <-time.After(ttWait):
			test.Fatalf("the TUN's UDP session got no reply from one of its targets %v within %v", flow.targets, ttWait)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(ttWait):
		test.Fatalf("the TUN's UDP session still served %v after ctx ended", ttWait)
	}
	if stats := ttRuleStats(test, app, sections.EntryTUN); stats.Total != 1 || stats.Active != 0 {
		test.Fatalf("the TUN's own stats after a UDP session to %v = %+v, want it counted once: total 1, active 0", flow.targets, stats)
	}
}

// TestReloadKeepsTheTUNThroughAChange has the TUN that runs take each change but those of its device, which open it again.
func TestReloadKeepsTheTUNThroughAChange(test *testing.T) {
	conf := &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
		Ways:    []config.Way{{Name: "out", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}},
	}
	opener := &capturetest.TUNOpener{}
	app, _ := ttNewTUNApp(test, conf, opener)
	app.reconfigureTUN = (&capturetest.Reconfigurer{}).Reconfigure
	ttStart(test, app)
	conf.TUN.Enabled = true
	ttSaveAndReload(test, app, conf)
	ttWaitStatus(test, app, ttTUNRuns)
	resolver := func(change func(*config.Resolver)) {
		r := value.Get(conf.DNS.Resolvers, "d")
		change(&r)
		testutil.Put(&conf.DNS.Resolvers, "d", r)
	}
	opened := 1
	for _, change := range []struct {
		name   string
		apply  func()
		reopen bool
	}{
		{name: "nothing", apply: func() {}},
		{name: "no_proxy", apply: func() { conf.NoProxy.List = []string{"10.0.0.0/8"} }},
		{name: "ip", apply: func() { conf.IP = config.IP{IPv6: config.Switch{Enabled: new(false)}} }},
		{name: "udp.mode", apply: func() { conf.UDP.Mode = config.UDPModeDirect }},
		{name: "udp.nat", apply: func() { conf.UDP.NAT = config.UDPNATSymmetric }},
		{name: "udp.idle", apply: func() { conf.UDP.Idle = config.Duration(5 * time.Second) }},
		{name: "dns default", apply: func() { conf.DNS = defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53:53"}}) }},
		{name: "dns servers", apply: func() {
			resolver(func(r *config.Resolver) { r.Servers = []string{"192.0.2.53:53", "tls://192.0.2.54"} })
		}},
		{name: "dns direct", apply: func() { resolver(func(r *config.Resolver) { r.Direct = true }) }},
		{name: "dns idle", apply: func() { resolver(func(r *config.Resolver) { r.Idle = config.Duration(5 * time.Second) }) }},
		{name: "dns.fake_ip", apply: func() { conf.DNS.FakeIP.Enabled = true }},
		{name: "dns.fake_ip off", apply: func() { conf.DNS.FakeIP.Enabled = false }},
		{name: "tproxy", apply: func() { conf.TPROXY.Enabled = true }},
		{name: "tproxy off", apply: func() { conf.TPROXY.Enabled = false }},
		{name: "tun.mtu", apply: func() { conf.TUN.MTU = 1400 }, reopen: true},
		{name: "tun.name", apply: func() { conf.TUN.Name = "tt-tun" }, reopen: true},
		{name: "tun.rules", apply: func() { conf.TUN.Rules = []string{"pass->203.0.113.0/24", "tcp", "udp"} }},
		{name: "tun.sets", apply: func() {
			conf.TUN.Rules = []string{"pass->@office", "tcp", "udp"}
			conf.TUN.Sets = []config.NetworkSet{{Name: "office", Networks: []string{"203.0.113.0/24"}}}
		}},
		{name: "tun.strict_routes", apply: func() { conf.TUN.StrictRoutes = true }, reopen: true},
		{name: "tun.forward_way", apply: func() { conf.TUN.ForwardWay = "out" }},
		{name: "the hops of its way", apply: func() { testutil.Put(&conf.Ways, "out", config.Way{Hops: []config.Hop{{"socks5://127.0.0.1:2"}}}) }},
	} {
		alpha := app.ruleAddress("alpha")
		change.apply()
		ttSaveAndReload(test, app, conf)
		if change.reopen {
			opened++
			ttWaitUntil(test, "the previous device to close after changing "+change.name, opener.Device(opened-2).Closed)
		}
		ttWaitStatus(test, app, ttTUNRuns)
		if calls := opener.Calls(); calls != opened || opener.Device(opened-1).Closed() {
			test.Fatalf("after changing %s: open calls = %d, want %d and the last device kept", change.name, calls, opened)
		}
		if address := app.ruleAddress("alpha"); address != alpha {
			test.Fatalf("changing %s moved the proxy from %s to %s", change.name, alpha, address)
		}
	}
}

// TestReloadOfTheProxiesKeepsTheTUN changes the proxies, down to none, under a TUN that runs, which goes on.
func TestReloadOfTheProxiesKeepsTheTUN(test *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(conf *config.Config)
	}{
		{name: "deleted", change: func(conf *config.Config) { testutil.Drop(&conf.Proxies, "alpha") }},
		{name: "none left", change: func(conf *config.Config) { conf.Proxies = nil }},
		{name: "disabled", change: func(conf *config.Config) {
			alpha := ttHTTPProxy(0, "")
			alpha.Enabled = new(false)
			testutil.Put(&conf.Proxies, "alpha", alpha)
		}},
		{name: "remote", change: func(conf *config.Config) {
			alpha := ttHTTPProxy(0, "")
			alpha.ListenWay = "far"
			conf.Ways = []config.Way{{Name: "far", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}}
			testutil.Put(&conf.Proxies, "alpha", alpha)
		}},
		{name: "virtual", change: func(conf *config.Config) {
			alpha := ttHTTPProxy(0, "")
			alpha.Listen = config.VirtualScheme + "tt-alpha"
			testutil.Put(&conf.Proxies, "alpha", alpha)
		}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			opener := &capturetest.TUNOpener{}
			app, _ := ttNewTUNApp(test, &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, ""))}, TUN: config.TUN{Enabled: true},
			}, opener)
			ttStart(test, app)
			ttWaitStatus(test, app, ttTUNRuns)
			tun := ttRuntimes(app)[sections.EntryTUN]
			// The remote listener's first bind may fail; only the TUN matters here.
			_ = app.set(test, scenario.change)
			if !ttTUNRuns(app.Status()) || ttRuntimes(app)[sections.EntryTUN] != tun || opener.Calls() != 1 || opener.Device(0).Closed() {
				test.Fatalf("status = %+v, open calls = %d; want the TUN of before kept", app.Status().Rules, opener.Calls())
			}
		})
	}
}

func TestStopClosesTheTUN(test *testing.T) {
	opener := &capturetest.TUNOpener{}
	app, _ := ttNewTUNApp(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: config.TUN{Enabled: true}}, opener)
	ttStart(test, app)
	ttWaitStatus(test, app, ttTUNRuns)
	app.Stop()
	ttWaitUntil(test, "the device to close on stop", opener.Device(0).Closed)
	if err := app.set(test, func(conf *config.Config) { conf.TUN.MTU = 1400 }); err != nil {
		test.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if calls := opener.Calls(); calls != 1 {
		test.Fatalf("open calls = %d after a config applied once stopped, want 1", calls)
	}
}

// TestTUNOpensAtStartWithoutAProxy has the TUN be all a config runs, and refuses one whose way there is none of.
func TestTUNOpensAtStartWithoutAProxy(test *testing.T) {
	conf := &config.Config{TUN: config.TUN{Enabled: true, ForwardWay: "out"}, Ways: []config.Way{{Name: "out"}}}
	opener := &capturetest.TUNOpener{}
	app, _ := ttNewTUNApp(test, conf, opener)
	if status := ttStart(test, app); len(status.Rules) != 1 || !ttTUNRuns(status) || status.Rules[0].Kind != entry.KindTUN {
		test.Fatalf("status = %+v, want the TUN alone", status.Rules)
	}

	conf.TUN.ForwardWay = "later"
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err == nil || !strings.Contains(err.Error(), `tun.forward_way "later" is not one of ways`) {
		test.Fatalf("a TUN of a missing way = %v, want it refused", err)
	}
	if opener.Device(0).Closed() || opener.Calls() != 1 {
		test.Fatal("the TUN of before did not go on")
	}
	testutil.Put(&conf.Ways, "later", config.Way{Hops: []config.Hop{{"socks5://127.0.0.1:1"}}})
	ttSaveAndReload(test, app, conf)
	ttWaitStatus(test, app, ttTUNRuns)
	if calls := opener.Calls(); calls != 1 || opener.Device(0).Closed() {
		test.Fatalf("open calls = %d, want the TUN kept with its new way", calls)
	}
}

func TestTUNSendsDNSByTheWayOfItsResolverOrDirectly(test *testing.T) {
	for _, scenario := range []struct {
		name string
		dns  config.DNS
		// via is "way" for the way of the resolver, "direct" for this machine and "" for the way of the TUN.
		via string
		// tunDNS names the resolver the TUN answers by.
		tunDNS string
	}{
		{name: "no way", dns: defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53"}})},
		{name: "the way of the TUN", dns: defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53"}, ForwardWay: "alpha"})},
		{name: "another way", dns: defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53"}, ForwardWay: "beta"}), via: "way"},
		{name: "direct", dns: defaultOf(config.Resolver{Servers: []string{"tcp://192.0.2.53"}, Direct: true}), via: "direct"},
		// The way is that of the resolver tun.dns names, not that of the default one.
		{
			name: "tun.dns naming a resolver of a way", tunDNS: "g",
			dns: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "d", Servers: []string{"tcp://192.0.2.54"}, Direct: true},
				{Name: "g", Servers: []string{"tcp://192.0.2.53"}, ForwardWay: "beta"},
			}},
			via: "way",
		},
		{
			name: "tun.dns naming a direct resolver", tunDNS: "g",
			dns: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "d", Servers: []string{"tcp://192.0.2.54"}, ForwardWay: "beta"},
				{Name: "g", Servers: []string{"tcp://192.0.2.53"}, Direct: true},
			}},
			via: "direct",
		},
		{
			name: "tun.dns naming a resolver of no way", tunDNS: "g",
			dns: config.DNS{Default: "d", Resolvers: []config.Resolver{
				{Name: "d", Servers: []string{"tcp://192.0.2.54"}, ForwardWay: "beta"},
				{Name: "g", Servers: []string{"tcp://192.0.2.53"}},
			}},
		},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			// A proxy of its own, which the way beta asks to CONNECT, for each scenario.
			proxy := ttConnectRecorder(test)
			conf := &config.Config{
				Proxies: []config.Proxy{testutil.Named("gamma", ttHTTPProxy(0, "beta"))},
				DNS:     scenario.dns,
				TUN:     config.TUN{ForwardWay: "alpha", DNS: scenario.tunDNS},
				Ways:    []config.Way{{Name: "alpha"}, {Name: "beta", Hops: []config.Hop{{"http://" + proxy.addr}}}},
			}
			app, opts := ttSelectTUNOptions(test, conf)
			switch scenario.via {
			case "":
				if opts.DNS.Dialer != nil || opts.DNS.ListenConfig != nil {
					test.Fatalf("DNS dialer %v and listen config %v, want the TUN's own", opts.DNS.Dialer, opts.DNS.ListenConfig)
				}
			case "direct":
				if opts.DNS.Dialer != opts.DNS.DirectDialer || opts.DNS.ListenConfig == nil {
					test.Fatalf("DNS dialer %v and listen config %v, want those of the direct servers", opts.DNS.Dialer, opts.DNS.ListenConfig)
				}
			case "way":
				if opts.DNS.Dialer == nil || opts.DNS.ListenConfig == nil {
					test.Fatalf("DNS dialer %v and listen config %v, want those of the way beta", opts.DNS.Dialer, opts.DNS.ListenConfig)
				}
				ctx, cancel := context.WithTimeout(context.Background(), ttWait)
				defer cancel()
				if conn, err := opts.DNS.Dialer.DialContext(ctx, "tcp", "192.0.2.53:53"); err == nil {
					conn.Close()
				}
				if got := proxy.targets(); !slices.Equal(got, []string{"192.0.2.53:53"}) {
					test.Fatalf("the way beta was asked to CONNECT %q, want the DNS server", got)
				}
				// The queries are of the resolver's way, not of what else goes by it.
				for _, rule := range gather(test, app.metrics).Rules {
					if rule.Stats.Total != 0 || rule.Stats.Dials != 0 || len(rule.Targets) != 0 {
						test.Fatalf("the query was counted on %q: %+v", rule.Name, rule)
					}
				}
			}
		})
	}
}

// defaultOf is the DNS of r alone, named d, the default.
func defaultOf(r config.Resolver) config.DNS {
	return config.DNS{Default: "d", Resolvers: []config.Resolver{testutil.Named("d", r)}}
}
