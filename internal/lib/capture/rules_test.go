package capture

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/netflow/rule"
)

// TestDefaultRulesNameTheSets has the default rules parse, and name no set the runtime does not fill.
func TestDefaultRulesNameTheSets(t *testing.T) {
	filled := []string{rule.Reserved, NoProxySet, FakeIPSet, TUNAddressesSet, IPOffSet}
	conf := config.Default()
	for _, text := range slices.Concat(conf.TUN.Rules, conf.TPROXY.Rules) {
		r, err := rule.Parse(text)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		for _, name := range slices.Concat(r.Sets, r.SourceSets) {
			if !slices.Contains(filled, name) {
				t.Errorf("%q names the set %q", text, name)
			}
		}
	}
}

func TestReachable(t *testing.T) {
	parse := func(texts ...string) []rule.Rule {
		var rules []rule.Rule
		for _, text := range texts {
			r, err := rule.Parse(text)
			if err != nil {
				t.Fatal(err)
			}
			rules = append(rules, r)
		}
		return rules
	}
	sets := rule.Sets{"tailscale": {netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48")}}
	got := Reachable(parse("pass->@tailscale", "pass->100.64.0.0/10,fd7a:115c:a1e0::/48", "tcp->100.100.0.0/16", "pass->100.64.0.0/10,10.0.0.0/8", "tcp", "tcp->443", "udp"), sets)
	if want := parse("pass->@tailscale", "pass->100.64.0.0/10,10.0.0.0/8", "tcp", "udp"); !reflect.DeepEqual(got, want) {
		t.Fatalf("Reachable = %v, want %v", got, want)
	}
}
