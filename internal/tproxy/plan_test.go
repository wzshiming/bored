package tproxy

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/netflow/rule"

	systproxy "github.com/wzshiming/tproxy"
)

func TestPlanDropsARuleOfNoProxyAloneWithoutNoProxyNetworks(test *testing.T) {
	got := PlanOf(config.TPROXY{Rules: []string{"pass->@no_proxy", "pass->@no_proxy,@local", "pass->@no_proxy:443", "pass:tls->@no_proxy,example.com", "pass<-@no_proxy", "tcp->443<-@no_proxy,10.0.0.0/8", "tcp"}}, capture.Facts{}).Config
	if want := testutil.Rules(test, "pass->@local", "pass:tls->example.com", "tcp->443<-10.0.0.0/8", "tcp"); !reflect.DeepEqual(got.Rules, want) || got.Sets != nil {
		test.Fatalf("rules %v sets %v, want %v and no sets", got.Rules, got.Sets, want)
	}
}

// TestPlanBesideATUN has the capture beside a TUN leave to it what comes from its addresses.
func TestPlanBesideATUN(test *testing.T) {
	facts := capture.Facts{TUNHosts: capture.TUNAddressHosts(nil)}
	plan := PlanOf(config.TPROXY{}, facts)
	// Fake IP is off: the rule of fake_ip matches nothing and is left out.
	if want := testutil.Rules(test, "pass<-@tun_addresses", "udp->53", "tcp->53", "pass->@reserved,@local", "tcp", "udp"); !reflect.DeepEqual(plan.Config.Rules, want) {
		test.Errorf("rules = %v, want %v", plan.Config.Rules, want)
	}
	want := rule.Sets{
		capture.TUNAddressesSet: {netip.MustParsePrefix("198.18.0.1/32"), netip.MustParsePrefix("fd00:6a77:7761::1/128")},
	}
	if !reflect.DeepEqual(plan.Config.Sets, want) {
		test.Errorf("sets = %v, want %v", plan.Config.Sets, want)
	}
	if alone := PlanOf(config.TPROXY{}, capture.Facts{}).Config; alone.Rules[0].String() != "udp->53" || alone.Sets != nil {
		test.Errorf("alone = %+v, want the default rules alone", alone)
	}
}

// TestPlanOfTheDefault has a capture that leaves its rules out taken as one that writes the defaults, with every set they
// name filled, and one with rules of its own by those alone.
func TestPlanOfTheDefault(test *testing.T) {
	facts := capture.Facts{
		NoProxy: []string{"11.0.0.0/8"}, FakeRanges: []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")},
		TUNHosts: capture.TUNAddressHosts(nil), IP: config.IP{IPv6: config.Switch{Enabled: new(false)}},
	}
	plan := PlanOf(config.TPROXY{}, facts)
	if want := PlanOf(config.Default().TPROXY, facts); !reflect.DeepEqual(plan, want) {
		test.Errorf("the plan without rules = %+v, want that of the defaults %+v", plan, want)
	}
	if want := testutil.Rules(test, config.Default().TPROXY.Rules...); !reflect.DeepEqual(plan.Config.Rules, want) {
		test.Errorf("rules = %v, want %v", plan.Config.Rules, want)
	}
	if got := PlanOf(config.TPROXY{Rules: []string{"tcp"}}, facts).Config.Rules; !reflect.DeepEqual(got, testutil.Rules(test, "tcp")) {
		test.Errorf("rules = %v, want its own alone", got)
	}
}

// TestPlansTellWhatAChangeRestarts checks which changes a capture takes in place, by the key of its plan, and which
// restart it, by its fingerprint.
func TestPlansTellWhatAChangeRestarts(test *testing.T) {
	for _, scenario := range []struct {
		name              string
		config            config.TPROXY
		facts             capture.Facts
		inPlace, restarts bool
	}{
		{name: "way", config: config.TPROXY{ForwardWay: "out", DNS: "lan"}},
		{name: "backend", config: config.TPROXY{Backend: config.BackendNFTables}, restarts: true},
		{name: "rules", config: config.TPROXY{Rules: []string{"tcp"}}, inPlace: true},
		{name: "sets", config: config.TPROXY{Sets: []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8"}}}}, inPlace: true},
		{name: "the TUN", facts: capture.Facts{TUNHosts: capture.TUNAddressHosts(nil)}, inPlace: true},
		{name: "a family off", facts: capture.Facts{IP: config.IP{IPv6: config.Switch{Enabled: new(false)}}}, inPlace: true},
		{name: "no_proxy", facts: capture.Facts{NoProxy: []string{"11.0.0.0/8"}}, inPlace: true},
	} {
		if got := PlanOf(scenario.config, scenario.facts).Key() != PlanOf(config.TPROXY{}, capture.Facts{}).Key(); got != scenario.inPlace {
			test.Errorf("%s: the key of the plan changed = %v, want %v", scenario.name, got, scenario.inPlace)
		}
		if got := Fingerprint(scenario.config) != Fingerprint((config.TPROXY{})); got != scenario.restarts {
			test.Errorf("%s: the fingerprint changed = %v, want %v", scenario.name, got, scenario.restarts)
		}
	}
}

// TestPlanOfRulesWithoutTheSetsStays has the TUN and the families change nothing for rules that do not name their sets.
func TestPlanOfRulesWithoutTheSetsStays(test *testing.T) {
	own := config.TPROXY{Rules: []string{"tcp"}}
	facts := capture.Facts{TUNHosts: capture.TUNAddressHosts(nil), IP: config.IP{IPv6: config.Switch{Enabled: new(false)}}}
	if got, want := PlanOf(own, facts), PlanOf(own, capture.Facts{}); !reflect.DeepEqual(got, want) {
		test.Errorf("the plan = %+v, want %+v", got, want)
	}
}

// TestEveryBackendInstallsThePlan checks what each backend installs for the plan of the default rules, on both families.
func TestEveryBackendInstallsThePlan(test *testing.T) {
	for _, backend := range systproxy.AllBackends() {
		plan := PlanOf(config.TPROXY{Backend: backend}, capture.Facts{NoProxy: []string{"203.0.113.0/24"}})
		got := explain(test, plan)
		if got.Backend != backend || len(got.Families) != 2 || got.Families[0].Family != "IPv4" || len(got.Families[0].System) == 0 || len(got.Families[0].Sockets) == 0 {
			test.Fatalf("%s: installs %+v, want both families with their rules and sockets", backend, got)
		}
		text := ""
		for _, part := range got.Families[0].System {
			text += part.Text
		}
		// The wide reserved blocks are the packet filter's; no_proxy's /24 is too narrow for it, the runtime lets it through.
		// WinDivert writes a network as the range of its addresses.
		if !strings.Contains(text, "10.0.0.0") || strings.Contains(text, "203.0.113.0") {
			test.Errorf("%s: the IPv4 system rules want 10.0.0.0/8 and not no_proxy:\n%s", backend, text)
		}
		passes := installed(got, plan, "pass->@reserved,@no_proxy,@local")
		if len(passes) == 0 {
			test.Errorf("%s: the pass rule is not installed among %+v", backend, got.Rules)
		}
		for _, pass := range passes {
			if pass.To != 0 || pass.Reject || !slices.Contains(pass.Narrow, netip.MustParsePrefix("203.0.113.0/24")) {
				test.Errorf("%s: the pass rule %+v, want no_proxy among its narrow destinations", backend, pass)
			}
		}
	}
}

// TestPlanSplitsTheTrafficBetweenThePacketFilterAndTheRuntime checks the rules the packet filter installs for a plan, by
// family, and those the runtime still decides the captured flows by.
func TestPlanSplitsTheTrafficBetweenThePacketFilterAndTheRuntime(test *testing.T) {
	plan := PlanOf(config.TPROXY{
		Backend: config.BackendPF, Rules: []string{"udp->53", "pass->@reserved,@no_proxy,@local", "tcp->@office", "tcp", "udp"},
		Sets: []config.NetworkSet{{Name: "office", Networks: []string{"93.184.216.34"}}},
	}, capture.Facts{NoProxy: []string{"203.0.113.0/24"}})
	got := explain(test, plan)
	var rows []string
	for _, r := range got.Rules {
		action := "pass"
		if r.Reject {
			action = "reject"
		} else if r.To != 0 {
			action = "capture"
		}
		rows = append(rows, strings.Join([]string{plan.Config.Rules[r.Rule].String(), r.Network, action, strings.Join(r.Families, ",")}, " "))
	}
	want := []string{
		"udp->53 udp capture IPv4,IPv6",
		"pass->@reserved,@no_proxy,@local tcp pass IPv4,IPv6",
		"pass->@reserved,@no_proxy,@local udp pass IPv4,IPv6",
		// The office has no IPv6 address.
		"tcp->@office tcp capture IPv4",
		"tcp tcp capture IPv4,IPv6",
		"udp udp capture IPv4,IPv6",
	}
	if !slices.Equal(rows, want) {
		test.Errorf("rules =\n%s\nwant\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if want := (rule.Sets{capture.NoProxySet: {netip.MustParsePrefix("203.0.113.0/24")}, "office": {netip.MustParsePrefix("93.184.216.34/32")}}); !reflect.DeepEqual(plan.Config.Sets, want) {
		test.Errorf("sets = %v, want %v", plan.Config.Sets, want)
	}
	// The queries to one port have a socket of their own, beside those of TCP and of the other UDP.
	for _, family := range got.Families {
		if len(family.Sockets) != 3 || !slices.ContainsFunc(family.Sockets, func(s systproxy.Socket) bool { return s.Network == "udp" && s.Target == 53 }) {
			test.Errorf("%s: sockets = %+v, want those of TCP, UDP and UDP to port 53", family.Family, family.Sockets)
		}
	}
	// The runtime lets the narrow destinations of the pass rule through, so it decides from that rule on; the rule of the
	// office is IPv4's alone, so each family has rules of its own.
	if len(got.Families) != 2 || len(got.Families[0].Process) != 5 || len(got.Families[1].Process) != 4 {
		test.Errorf("families = %+v, want the runtime to decide by five rules for IPv4 and four for IPv6", got.Families)
	}
	for _, pass := range installed(got, plan, "pass->@reserved,@no_proxy,@local") {
		if narrow := pass.Narrow; !slices.Contains(narrow, netip.MustParsePrefix("203.0.113.0/24")) || !slices.Contains(narrow, netip.MustParsePrefix("192.0.2.0/24")) || slices.Contains(narrow, netip.MustParsePrefix("10.0.0.0/8")) {
			test.Errorf("the narrow destinations of the pass rule are %v, want no_proxy and the narrow reserved blocks", narrow)
		}
	}
}

// TestPlanRejectsDisabledFamilyInThePacketFilter has the packet filter itself reject the public addresses of a
// family ip turns off, with the defaults of TPROXY alone and beside the TUN: the reject is not handed to the runtime,
// as one of a whole family after the narrow reserved blocks the rules let through would be.
func TestPlanRejectsDisabledFamilyInThePacketFilter(t *testing.T) {
	for _, test := range []struct {
		ip     config.IP
		family string
	}{
		{config.IP{IPv6: config.Switch{Enabled: new(false)}}, "IPv6"},
		{config.IP{IPv4: config.Switch{Enabled: new(false)}}, "IPv4"},
	} {
		for _, besideTUN := range []bool{false, true} {
			facts := capture.Facts{NoProxy: []string{"192.0.2.7", "2001:db8::7"}, IP: test.ip}
			if besideTUN {
				facts.TUNHosts = capture.TUNAddressHosts(nil)
			}
			plan := PlanOf(config.TPROXY{}, facts)
			got := explain(t, plan)
			rejects := installed(got, plan, "reject->@ip_off")
			if len(rejects) == 0 {
				t.Errorf("beside the TUN %v, %+v: no rule reject->@ip_off among %+v", besideTUN, test.ip, got.Rules)
			}
			for _, r := range rejects {
				if !r.Reject || !slices.Contains(r.Families, test.family) {
					t.Errorf("beside the TUN %v, %+v: the packet filter installs %+v, want a reject of %s", besideTUN, test.ip, r, test.family)
				}
			}
		}
	}
}

// explain is how the capture of plan splits its traffic between the packet filter and the runtime.
func explain(t *testing.T, plan Plan) systproxy.Explanation {
	t.Helper()
	explained, err := systproxy.Explain(plan.Config)
	if err != nil {
		t.Fatal(err)
	}
	return explained
}

// installed are the rules of e the packet filter installs for the rule of plan written as text.
func installed(e systproxy.Explanation, plan Plan, text string) []systproxy.SystemRule {
	var rules []systproxy.SystemRule
	for _, r := range e.Rules {
		if plan.Config.Rules[r.Rule].String() == text {
			rules = append(rules, r)
		}
	}
	return rules
}
