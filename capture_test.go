package bored

import (
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
)

func TestPlans(t *testing.T) {
	conf := &config.Config{
		NoProxy: config.NoProxy{List: []string{"192.0.2.7"}},
		TUN:     config.TUN{Enabled: true, Rules: []string{"pass->@no_proxy", "tcp"}},
		TPROXY:  config.TPROXY{Rules: []string{"pass<-@tun_addresses", "tcp"}},
	}
	dir := t.TempDir()
	plan := TUNPlanOf(conf.TUN, CaptureFactsOf(conf, dir))
	if len(plan.Device.Routes) == 0 || len(plan.Rules) != 2 || !slices.Equal(plan.Sets[NoProxySet], []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}) {
		t.Errorf("TUNPlanOf() = %+v", plan)
	}
	if c := TPROXYPlanOf(conf.TPROXY, CaptureFactsOf(conf, dir)).Config; len(c.Rules) != 2 || !slices.Equal(c.Sets[TUNAddressesSet], TUNAddressHosts(nil)) {
		t.Errorf("TPROXYPlanOf() = %v, %v", c.Rules, c.Sets)
	}
	// Without a TUN its addresses are none, and the rule that names them alone is left out.
	conf.TUN.Enabled = false
	if c := TPROXYPlanOf(conf.TPROXY, CaptureFactsOf(conf, dir)).Config; len(c.Rules) != 1 {
		t.Errorf("TPROXYPlanOf() without a TUN = %v", c.Rules)
	}
}

func TestCacheFileOfNoProxyIsRead(t *testing.T) {
	dir, url := t.TempDir(), "https://example.com/no_proxy"
	if err := os.MkdirAll(NoProxyCacheDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(CacheFile(NoProxyCacheDir(dir), url), []byte("10.1.2.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := &config.Config{NoProxy: config.NoProxy{FromFile: []string{url}}, TUN: config.TUN{Rules: []string{"pass->@no_proxy", "tcp"}}}
	if plan := TUNPlanOf(conf.TUN, CaptureFactsOf(conf, dir)); len(plan.Sets[NoProxySet]) != 1 {
		t.Errorf("sets = %v", plan.Sets)
	}
}

func TestParseHosts(t *testing.T) {
	got, err := ParseHosts(strings.NewReader("\ufeff127.0.0.1 b a. # c\nfe80::1%lo0 z\n::ffff:127.0.0.1 A\n10.0.0.1 a *.x\n"))
	one, two := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.1")
	want := []HostsEntry{{Domain: "b", Addresses: []netip.Addr{one}}, {Domain: "a", Addresses: []netip.Addr{one, two}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ParseHosts() = %v, %v, want %v", got, err, want)
	}
}
