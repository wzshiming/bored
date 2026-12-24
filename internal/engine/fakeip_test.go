package engine

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/netflow/netset"

	netrule "github.com/wzshiming/netflow/rule"
)

func TestTUNServesFakeIP(test *testing.T) {
	defaults := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:6a77:7761:1::/64")}
	for _, scenario := range []struct {
		name   string
		fake   config.FakeIP
		ranges []netip.Prefix
	}{
		{name: "off"},
		{name: "off with ranges", fake: config.FakeIP{Ranges: []string{"10.200.0.0/16"}}},
		{name: "default ranges", fake: config.FakeIP{Enabled: true}, ranges: defaults},
		{name: "own range", fake: config.FakeIP{Enabled: true, Ranges: []string{"10.200.0.0/16"}}, ranges: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			// Rules of its own capture the fake addresses as they name them, as the defaults do.
			own := config.TUN{Rules: []string{"->@fake_ip", "tcp", "udp"}}
			app, opts := ttSelectTUNOptions(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: own, DNS: config.DNS{FakeIP: scenario.fake}})
			if scenario.ranges == nil {
				if opts.FakeIP.Pool != nil || app.fake.Load() != nil {
					test.Fatalf("TUN served with the pool %p of fake addresses, want none", opts.FakeIP.Pool)
				}
				// Without fake addresses, the rule of fake_ip alone matches nothing and is left out.
				if rules, _ := tun.PlanOf(own, capture.Facts{}).Decide(); !reflect.DeepEqual(opts.Rules, rules) || len(rules) != 2 {
					test.Fatalf("TUN served with rules %v, want its own less the rule of fake_ip %v", opts.Rules, rules)
				}
				return
			}
			pool := opts.FakeIP.Pool
			if pool == nil || !testutil.HoldsRanges(pool.Contains, scenario.ranges, defaults) {
				test.Fatalf("TUN served with other fake addresses than those of %v", scenario.ranges)
			}
			if opts.FakeIP.Rules == nil || opts.FakeIP.Rules() == nil || opts.FakeIP.Direct == nil || opts.FakeIP.DirectListenConfig == nil {
				test.Fatalf("TUN served with fake addresses %+v, want them decided by rules and let through directly", opts.FakeIP)
			}
			if app.fake.Load() != pool {
				test.Fatal("the dialers translate the fake addresses of another pool than the TUN's")
			}
			// The rule of fake_ip captures the fake addresses, which the TUN routes.
			if rules, _ := tun.PlanOf(own, capture.Facts{FakeRanges: scenario.ranges}).Decide(); !reflect.DeepEqual(opts.Rules, rules) || len(rules) != 3 {
				test.Fatalf("TUN served with rules %v, want the fake addresses captured first, %v", opts.Rules, rules)
			}
			routes := netset.PrefixesOf(opts.Config.Routes...)
			for _, network := range scenario.ranges {
				if !routes.Contains(network.Addr().Next()) {
					test.Fatalf("the TUN routes %v leave the fake addresses %v out", opts.Config.Routes, network)
				}
			}
			if routes := tun.PlanOf(own, ttFacts(app)).Routes(); !routes.Contains(scenario.ranges[0].Addr().Next()) {
				test.Fatalf("the plan of the last reload routes %v, which leave the fake addresses out", routes.Prefixes())
			}
			// The flows to the fake addresses are decided by the domains of the rules alone.
			matcher := opts.FakeIP.Rules()
			if got, ok := matcher.First(netrule.Traffic{Network: "tcp", Dst: netip.AddrPortFrom(scenario.ranges[0].Addr().Next(), 443), Domain: "example.com"}); !ok || got.Action != netrule.Capture {
				test.Fatalf("a flow to a fake address of example.com is decided %+v, %v, want captured", got, ok)
			}
			app.Stop()
			app.Wait()
			if app.fake.Load() != nil {
				test.Fatal("the dialers still translate the fake addresses of a TUN that stopped")
			}
		})
	}
}
