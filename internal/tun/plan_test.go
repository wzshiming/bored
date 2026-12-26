package tun

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"

	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
	systun "github.com/wzshiming/tun"
)

// TestDefaultAddressesAreTheDevices checks that the config, which keeps the fake addresses out of the TUN's subnets,
// knows the addresses of a TUN of no addresses.
func TestDefaultAddressesAreTheDevices(test *testing.T) {
	var addresses []string
	for _, address := range systun.DefaultConfig().Addresses {
		addresses = append(addresses, address.String())
	}
	if !slices.Equal(addresses, config.Default().TUN.Addresses) {
		test.Errorf("the default addresses = %v, want the device's %v", config.Default().TUN.Addresses, addresses)
	}
}

func TestTUNConfigRoutesWhatTheRulesCapture(test *testing.T) {
	sysDefaults := systun.DefaultConfig()
	if got := PlanOf(config.TUN{}, capture.Facts{}).Device; got.Name != deviceName() || !reflect.DeepEqual(got.Addresses, sysDefaults.Addresses) || got.MTU != int(config.Default().TUN.MTU) || got.Linux.StrictRoutes {
		test.Fatalf("the plan without settings = %+v, want tun's defaults named %q with MTU %d", got, deviceName(), int(config.Default().TUN.MTU))
	}
	addresses := []string{"198.18.0.1/30", "fd00::1/64"}
	defaultRoutes := func(addresses []netip.Prefix, bypass ...string) netset.Prefixes {
		return netset.PrefixesOf(defaultRoutesOf(addresses, bypass...)...)
	}
	all := systun.DefaultRoutes(value.Networks(addresses))
	for _, scenario := range []struct {
		name    string
		noProxy []string
		tun     config.TUN
		want    netset.Prefixes
		// routed and unrouted are addresses the routes hold and leave out.
		routed, unrouted []string
	}{
		// The reserved blocks stay with the system's routes, Tailscale's hosts and MagicDNS among them; the NAT64 prefixes are
		// routed, the rest of ::/8 is not.
		{
			name: "defaults", want: defaultRoutes(sysDefaults.Addresses),
			routed:   []string{"100.63.255.255", "100.128.0.0", "11.0.0.1", "2001:4860::8888", "64:ff9b::808:808"},
			unrouted: []string{"100.100.100.100", "100.101.102.103", "fd7a:115c:a1e0::53", "fd7a:115c:a1e1::1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "::1"},
		},
		{name: "IPv4 address", tun: config.TUN{Addresses: []string{"198.18.0.1/30"}}, want: defaultRoutes([]netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")})},
		{name: "IPv6 address", tun: config.TUN{Addresses: []string{"fd00::1/64"}}, want: defaultRoutes([]netip.Prefix{netip.MustParsePrefix("fd00::1/64")})},
		// The wide no_proxy CIDRs stay off the TUN; the narrow ones stay routed, and the rules let their flows through.
		{
			name: "no_proxy", noProxy: []string{"13.0.0.0/24", "2400:cb00::1", "11.0.0.0/8", "2a00::/16"}, want: defaultRoutes(sysDefaults.Addresses, "13.0.0.0/24", "2400:cb00::1/128", "11.0.0.0/8", "2a00::/16"),
			routed: []string{"2400:cb00::2", "13.0.0.9", "2400:cb00::1"}, unrouted: []string{"11.2.3.4", "2a00::1"},
		},
		{name: "every flow", tun: config.TUN{Rules: []string{"tcp", "udp"}}, want: all},
		// A rule of ports, protocols or domains may match any destination: the TUN routes them all and the runtime decides.
		{name: "DNS first", tun: config.TUN{Rules: []string{"udp->53", "pass->@reserved", "tcp"}}, want: all},
		{name: "reserved passed first", tun: config.TUN{Rules: []string{"pass->@reserved", "tcp"}}, want: all.Difference(wide(rule.ReservedPrefixes()...))},
		// The machine's addresses take no route: passing @local, as the defaults do like TPROXY's, keeps nothing more.
		{name: "local passed", tun: config.TUN{Rules: []string{"pass->@reserved,@local", "tcp"}}, want: all.Difference(wide(rule.ReservedPrefixes()...))},
		// The narrow networks a rule passes stay routed: the rules let their flows through.
		{name: "a set and no_proxy passed", noProxy: []string{"192.0.2.7", "12.0.0.0/16"}, tun: config.TUN{Rules: []string{"pass->@office,@no_proxy", "tcp"}, Sets: []config.NetworkSet{{Name: "office", Networks: []string{"203.0.113.0/24", "11.0.0.0/8"}}}}, want: all.Difference(parsePrefixes("11.0.0.0/8", "12.0.0.0/16"))},
		// Without no_proxy networks, the rule passes only the destinations it names besides.
		{name: "no no_proxy networks", tun: config.TUN{Rules: []string{"pass->@no_proxy,11.0.0.0/8", "tcp"}}, want: all.Difference(parsePrefixes("11.0.0.0/8"))},
		{name: "part of the traffic passed", tun: config.TUN{Rules: []string{"pass:udp->203.0.113.0/24", "tcp"}}, want: all},
		{name: "some destinations captured", tun: config.TUN{Rules: []string{"office=tcp->10.0.0.0/8,2001:db8::/32", "reject:udp->192.0.2.0/24:443"}}, want: parsePrefixes("10.0.0.0/8", "2001:db8::/32", "192.0.2.0/24")},
	} {
		settings := scenario.tun
		if settings.Rules != nil {
			settings.Addresses = addresses
		}
		got := netset.PrefixesOf(PlanOf(settings, capture.Facts{NoProxy: scenario.noProxy}).Device.Routes...)
		if !reflect.DeepEqual(got.Prefixes(), scenario.want.Prefixes()) {
			test.Errorf("%s: the plan routes %v, want %v", scenario.name, got.Prefixes(), scenario.want.Prefixes())
		}
		for _, addr := range scenario.routed {
			if !got.Contains(netip.MustParseAddr(addr)) {
				test.Errorf("%s: the TUN leaves %s out", scenario.name, addr)
			}
		}
		for _, addr := range scenario.unrouted {
			if got.Contains(netip.MustParseAddr(addr)) {
				test.Errorf("%s: the TUN routes %s", scenario.name, addr)
			}
		}
	}
}

func TestTUNRulesDecideTheFlowsOfTheRoutes(test *testing.T) {
	rules, sets := PlanOf(config.TUN{}, capture.Facts{NoProxy: []string{"203.0.113.0/24"}}).Decide()
	for target, want := range map[string]rule.Action{
		"100.100.100.100:53":       rule.Pass,
		"[fd7a:115c:a1e0::1]:443":  rule.Pass,
		"203.0.113.9:443":          rule.Pass,
		"192.168.1.1:443":          rule.Pass,
		"[fd7a:115c:a1e1::1]:8080": rule.Pass,
		"8.8.8.8:53":               rule.Capture,
		"[2001:4860::8888]:443":    rule.Capture,
		"[64:ff9b::808:808]:443":   rule.Capture,
	} {
		traffic := rule.Traffic{Network: rule.TCP, Dst: netip.MustParseAddrPort(target)}
		if got := rule.Decide(rules, sets, traffic); got != want {
			test.Errorf("the default TUN rules decide %s for %s, want %s", got, target, want)
		}
	}
}

// overlays is the set of the overlay networks, as those of Tailscale, that the rules of the tests name.
var overlays = []config.NetworkSet{{Name: "overlay", Networks: []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}}}

func TestCaptureRulesLeaveOutWhatIsNeverReached(test *testing.T) {
	// The second rule is never reached after the first once no_proxy holds no networks.
	settings := config.TUN{Rules: []string{"pass->@overlay", "pass->100.64.0.0/10,fd7a:115c:a1e0::/48,@no_proxy", "tcp", "udp"}, Sets: overlays}
	rules := PlanOf(settings, capture.Facts{}).Rules
	if want := testutil.Rules(test, "pass->@overlay", "tcp", "udp"); !reflect.DeepEqual(rules, want) {
		test.Fatalf("rules %v, want %v", rules, want)
	}
	rules = PlanOf(settings, capture.Facts{NoProxy: []string{"192.0.2.0/24"}}).Rules
	if want := testutil.Rules(test, settings.Rules...); !reflect.DeepEqual(rules, want) {
		test.Fatalf("rules with no_proxy %v, want %v", rules, want)
	}
}

// defaultRoutesOf is what the runtime routes by default for addresses, tun's default routes less the wide reserved
// blocks and the wide networks of bypass, see wide.
func defaultRoutesOf(addresses []netip.Prefix, bypass ...string) []netip.Prefix {
	prefixes := rule.ReservedPrefixes()
	for _, network := range bypass {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	return systun.DefaultRoutes(addresses).Difference(wide(prefixes...)).Prefixes()
}

// wide are the prefixes a rule that lets all their traffic through keeps from the routes of the TUN, those of at most
// 16 bits of IPv4 and 48 of IPv6: a narrower one stays routed, and the rules let its flows through off the TUN.
func wide(prefixes ...netip.Prefix) netset.Prefixes {
	return netset.PrefixesOf(slices.DeleteFunc(slices.Clone(prefixes), func(prefix netip.Prefix) bool {
		return prefix.Addr().Is4() && prefix.Bits() > 16 || prefix.Addr().Is6() && prefix.Bits() > 48
	})...)
}

// parsePrefixes parses each of list.
func parsePrefixes(list ...string) netset.Prefixes {
	var prefixes []netip.Prefix
	for _, entry := range list {
		prefixes = append(prefixes, netip.MustParsePrefix(entry))
	}
	return netset.PrefixesOf(prefixes...)
}

// TestPlansTellWhatAChangeRestarts checks which changes a TUN takes in place, by the key of its plan, and which restart
// it, by its fingerprint.
func TestPlansTellWhatAChangeRestarts(test *testing.T) {
	for _, scenario := range []struct {
		name              string
		config            config.TUN
		facts             capture.Facts
		inPlace, restarts bool
	}{
		{name: "nothing"},
		{name: "way", config: config.TUN{ForwardWay: "out", DNS: "lan"}},
		{name: "default stack named", config: config.TUN{Stack: config.StackSystem}},
		{name: "stack of the same TCP", config: config.TUN{Stack: config.StackMixed}, restarts: true},
		{name: "stack", config: config.TUN{Stack: config.StackGVisor}, restarts: true},
		{name: "mtu", config: config.TUN{MTU: 1400}, restarts: true},
		{name: "name", config: config.TUN{Name: "tt-tun"}, restarts: true},
		{name: "strict routes", config: config.TUN{StrictRoutes: true}, restarts: true},
		{name: "addresses", config: config.TUN{Addresses: []string{"198.18.0.1/30"}}, restarts: true},
		{name: "rules", config: config.TUN{Rules: []string{"tcp"}}, inPlace: true},
		{name: "sets", config: config.TUN{Sets: []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8"}}}}, inPlace: true},
		{name: "no_proxy", facts: capture.Facts{NoProxy: []string{"11.0.0.0/8"}}, inPlace: true},
		{name: "no_proxy of a domain", facts: capture.Facts{NoProxy: []string{"example.com"}}},
		{name: "fake addresses", facts: capture.Facts{FakeRanges: []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}}, inPlace: true},
	} {
		if got := PlanOf(scenario.config, scenario.facts).Key() != PlanOf(config.TUN{}, capture.Facts{}).Key(); got != scenario.inPlace {
			test.Errorf("%s: the key of the plan changed = %v, want %v", scenario.name, got, scenario.inPlace)
		}
		if got := Fingerprint(scenario.config) != Fingerprint((config.TUN{})); got != scenario.restarts {
			test.Errorf("%s: the fingerprint changed = %v, want %v", scenario.name, got, scenario.restarts)
		}
	}
}

func TestHostAddresses(test *testing.T) {
	want := []netip.Addr{netip.MustParseAddr("198.18.0.1"), netip.MustParseAddr("fd00:6a77:7761::1")}
	if got := HostAddresses((config.TUN{})); !slices.Equal(got, want) {
		test.Errorf("the default addresses = %v, want %v", got, want)
	}
	if got := HostAddresses((config.TUN{Addresses: []string{"10.9.0.1/24"}})); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.9.0.1")}) {
		test.Errorf("the addresses = %v, want 10.9.0.1", got)
	}
}

func TestLiveRoutes(test *testing.T) {
	var routes LiveRoutes
	if got := routes.Load(); !got.Equal(netset.Prefixes{}) {
		test.Fatalf("routes before any = %v, want none", got)
	}
	routes.Store(parsePrefixes("10.0.0.0/8"))
	routes.Add(parsePrefixes("11.0.0.0/8"))
	if got := routes.Load(); !got.Equal(parsePrefixes("10.0.0.0/8", "11.0.0.0/8")) {
		test.Fatalf("routes = %v, want the old and the new ones", got)
	}
	routes.Store(parsePrefixes("11.0.0.0/8"))
	if got := routes.Load(); !got.Equal(parsePrefixes("11.0.0.0/8")) {
		test.Fatalf("routes = %v, want the new ones", got)
	}
}

// TestPlanSplitsTheTrafficBetweenTheRoutesAndTheRuntime checks which destinations the system routes into the TUN of a plan,
// and which of its rules the runtime still decides their flows by.
func TestPlanSplitsTheTrafficBetweenTheRoutesAndTheRuntime(test *testing.T) {
	plan := PlanOf(config.TUN{Addresses: []string{"198.18.0.1/30"}, Rules: []string{"pass->@no_proxy", "reject:quic", "tcp", "udp"}}, capture.Facts{NoProxy: []string{"11.0.0.0/8"}})
	got := explain(test, plan)
	routes := systun.DefaultRoutes([]netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}).Difference(parsePrefixes("11.0.0.0/8"))
	if !slices.Equal(got.Routes, routes.Prefixes()) {
		test.Fatalf("routes %v, want %v", got.Routes, routes.Prefixes())
	}
	// The pass rule before the first capture is the routes' to decide; the runtime decides the rest, sniffing for QUIC.
	if want := testutil.Rules(test, "reject:quic", "tcp", "udp"); !reflect.DeepEqual(got.Process, want) || !got.Process[0].Sniffs() {
		test.Fatalf("the runtime decides by %v, want %v", got.Process, want)
	}
	// After a rule of a port, which may match any destination, the runtime decides by every rule, with the sets they name.
	rules := []string{"udp->53", "office=tcp->@office,*.example.com<-10.1.0.0/16", "pass->@reserved,@no_proxy,@local", "reject:tls->ads.example", "tcp"}
	plan = PlanOf(config.TUN{Rules: rules, Sets: []config.NetworkSet{{Name: "office", Networks: []string{"10.8.0.0/16", "192.0.2.10"}}}}, capture.Facts{NoProxy: []string{"203.0.113.0/24"}})
	if got, want := explain(test, plan).Process, testutil.Rules(test, rules...); !reflect.DeepEqual(got, want) {
		test.Errorf("the runtime decides by %v, want %v", got, want)
	}
	if want := (rule.Sets{
		"office":           {netip.MustParsePrefix("10.8.0.0/16"), netip.MustParsePrefix("192.0.2.10/32")},
		capture.NoProxySet: {netip.MustParsePrefix("203.0.113.0/24")},
	}); !reflect.DeepEqual(plan.Sets, want) {
		test.Errorf("sets = %v, want %v", plan.Sets, want)
	}
}

// explain is how the TUN of plan splits its traffic between the system and the runtime.
func explain(test *testing.T, plan Plan) systun.Explanation {
	test.Helper()
	explained, err := systun.Explain(plan.Device, systun.Options{Rules: plan.Rules, Sets: plan.Sets})
	if err != nil {
		test.Fatal(err)
	}
	return explained
}

// TestPlanOfTheDefault has a TUN that leaves its settings out taken as one that writes the defaults, without opening anew
// for it, and one with rules of its own by those alone.
func TestPlanOfTheDefault(test *testing.T) {
	facts := capture.Facts{NoProxy: []string{"11.0.0.0/8"}, FakeRanges: value.Networks(config.Default().DNS.FakeIP.Ranges)}
	written := config.Default().TUN
	if got, want := PlanOf(config.TUN{}, facts), PlanOf(written, facts); !reflect.DeepEqual(got, want) {
		test.Errorf("the plan without settings = %+v, want that of the defaults %+v", got, want)
	}
	if got, want := Fingerprint(config.TUN{}), Fingerprint(written); got != want {
		test.Errorf("the fingerprint without settings = %s, want that of the defaults %s", got, want)
	}
	if got, want := PlanOf(config.TUN{}, facts).Rules, testutil.Rules(test, config.Default().TUN.Rules...); !reflect.DeepEqual(got, want) {
		test.Errorf("rules = %v, want %v", got, want)
	}
	if got := PlanOf(config.TUN{Rules: []string{"tcp"}}, facts).Rules; !reflect.DeepEqual(got, testutil.Rules(test, "tcp")) {
		test.Errorf("rules = %v, want its own alone", got)
	}
}
