package engine

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/netflow/netset"
)

// ttNewTransparentApp is an app whose TUN opens through opener and whose TPROXY capture runs through fake.
func ttNewTransparentApp(test *testing.T, conf *config.Config, opener *capturetest.TUNOpener, fake *capturetest.TProxy) *testApp {
	test.Helper()
	app, _ := ttNewTUNApp(test, conf, opener)
	app.tproxy = fake
	return app
}

// TestTUNAndTPROXYRunSideBySide runs the TUN and the TPROXY capture side by side, each with the default rules for
// that, the sockets of the runtime kept off the routes of the TUN; rules of their own, both still running, change them in place,
// and their switches turn them off with the settings kept.
func TestTUNAndTPROXYRunSideBySide(test *testing.T) {
	conf := &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, ""))},
		TUN:     config.TUN{Enabled: true},
		TPROXY:  config.TPROXY{Enabled: true},
	}
	opener, fake := &capturetest.TUNOpener{}, &capturetest.TProxy{}
	app := ttNewTransparentApp(test, conf, opener, fake)
	reconfigure := &capturetest.Reconfigurer{}
	app.reconfigureTUN = reconfigure.Reconfigure
	ttStart(test, app)
	status := ttWaitStatus(test, app, func(status entry.Status) bool { return ttTUNRuns(status) && ttTPROXYRuns(status) })
	var names []string
	for _, rule := range status.Rules {
		names = append(names, rule.Name)
		if (rule.Tun != "") != (rule.Kind == entry.KindTUN) || (rule.TProxy != "") != (rule.Kind == entry.KindTPROXY) {
			test.Fatalf("status = %+v, want each capture an entry of its own", status.Rules)
		}
	}
	if want := []string{"alpha", "beta", sections.EntryTPROXY, sections.EntryTUN}; !slices.Equal(names, want) {
		test.Fatalf("status of %q, want %q", names, want)
	}

	// The TUN routes every destination but the reserved ones; the TPROXY capture leaves to the TUN what comes
	// from the TUN's addresses, and captures the rest, as of a socket bound elsewhere,
	// with the default rules beside a TUN, as they are: no rule is put before them.
	routes := opener.Request(0).Routes
	if len(routes) == 0 || !slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		test.Fatalf("TUN routes = %v, want both families", routes)
	}
	cfg := fake.Request(0)
	var texts []string
	for _, r := range cfg.Rules {
		texts = append(texts, r.String())
	}
	// Fake IP is off: the rule of fake_ip matches nothing and is left out.
	if want := []string{"pass<-@tun_addresses", "udp->53", "tcp->53", "pass->@reserved,@local", "tcp", "udp"}; !slices.Equal(texts, want) {
		test.Fatalf("TPROXY rules = %q, want those beside a TUN %q", texts, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("198.18.0.1/32"), netip.MustParsePrefix("fd00:6a77:7761::1/128")}; !slices.Equal(cfg.Sets[capture.TUNAddressesSet], want) {
		test.Fatalf("TPROXY set %s = %v, want the TUN's addresses %v", capture.TUNAddressesSet, cfg.Sets[capture.TUNAddressesSet], want)
	}
	if held := app.tunRoutes.Load(); !slices.Equal(held.Prefixes(), netset.PrefixesOf(routes...).Prefixes()) {
		test.Fatalf("the sockets are kept off %v, want off the routes of the TUN %v", held, routes)
	}

	// IPv4 to the TUN, IPv6 and the DNS to the TPROXY capture, as rules of their own say: both still run, and take
	// them in place.
	runtimes := ttRuntimes(app)
	conf.TUN.Rules = []string{"pass->::/0", "tcp", "udp"}
	conf.TPROXY.Rules = []string{"udp->53", "tcp->53", "pass->0.0.0.0/0", "pass->@reserved,@local,@no_proxy", "tcp", "udp"}
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	updates := fake.Updated()
	if len(updates) == 0 || updates[len(updates)-1].Rules[2].String() != "pass->0.0.0.0/0" {
		test.Fatalf("TPROXY updates = %v, want its own rules", updates)
	}
	calls := reconfigure.Calls()
	if len(calls) != 1 || slices.ContainsFunc(calls[0].Routes, func(p netip.Prefix) bool { return p.Addr().Is6() }) {
		test.Fatalf("TUN reconfigured with %+v, want the routes of IPv4 alone", calls)
	}
	if after := ttRuntimes(app); !maps.Equal(after, runtimes) || opener.Calls() != 1 {
		test.Fatalf("runtimes %v, want %v, and %d TUN opened: the captures of before take the rules in place", after, runtimes, opener.Calls())
	}
	if runs, _, _ := fake.Counts(); runs != 1 {
		test.Fatalf("TPROXY runs = %d, want the capture of before to take the rules in place", runs)
	}

	conf.TUN.Enabled, conf.TPROXY.Enabled = false, false
	ttSaveAndReload(test, app, conf)
	status = app.Status()
	if len(status.Rules) != 2 || !status.Rules[0].Running || !status.Rules[1].Running {
		test.Fatalf("status with both off = %+v, want the proxies alone running", status.Rules)
	}
	ttWaitUntil(test, "the TUN to close", opener.Device(0).Closed)
	conf.TUN.Enabled, conf.TPROXY.Enabled = true, true
	ttSaveAndReload(test, app, conf)
	ttWaitStatus(test, app, func(status entry.Status) bool { return ttTUNRuns(status) && ttTPROXYRuns(status) })
	if got := fake.Request(1).Rules[2].String(); got != "pass->0.0.0.0/0" {
		test.Fatalf("the third rule of TPROXY turned on again is %q, want its own", got)
	}
}

// ttTPROXYRuns tells whether the TPROXY capture of status is up on a capturetest.TProxy.
func ttTPROXYRuns(status entry.Status) bool {
	rule := ttRule(status, sections.EntryTPROXY)
	return rule.Running && rule.TProxy == capturetest.Backend && rule.Error == ""
}

// TestTUNAndTPROXYEachRunAlone runs TPROXY and then the TUN in its place, each with the default rules it has alone.
func TestTUNAndTPROXYEachRunAlone(test *testing.T) {
	conf := &config.Config{
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
		TPROXY:  config.TPROXY{Enabled: true},
	}
	opener, fake := &capturetest.TUNOpener{}, &capturetest.TProxy{}
	app := ttNewTransparentApp(test, conf, opener, fake)
	ttStart(test, app)
	ttWaitStatus(test, app, ttTPROXYRuns)
	if calls := opener.Calls(); calls != 0 {
		test.Fatalf("TUN open calls = %d with TPROXY alone, want none", calls)
	}
	cfg := fake.Request(0)
	if cfg.Rules[0].String() != "udp->53" {
		test.Fatalf("TPROXY config = %+v, want the default rules alone", cfg)
	}
	conf.TPROXY.Enabled, conf.TUN.Enabled = false, true
	ttSaveAndReload(test, app, conf)
	status := ttWaitStatus(test, app, ttTUNRuns)
	if len(status.Rules) != 2 || !ttRule(status, "alpha").Running {
		test.Fatalf("status = %+v, want the proxy and the TUN alone", status.Rules)
	}
	if runs, _, _ := fake.Counts(); runs != 1 {
		test.Fatalf("TPROXY runs = %d with the TUN alone, want none more", runs)
	}
}

// TestACaptureThatFailsLeavesTheOtherRunning fails the TUN or TPROXY beside the other: that one and the proxies go on.
func TestACaptureThatFailsLeavesTheOtherRunning(test *testing.T) {
	for _, failing := range []string{sections.EntryTUN, sections.EntryTPROXY} {
		test.Run(failing, func(test *testing.T) {
			conf := &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
				TUN:     config.TUN{Enabled: true},
				TPROXY:  config.TPROXY{Enabled: true},
			}
			opener, fake, other := &capturetest.TUNOpener{}, &capturetest.TProxy{}, ttTPROXYRuns
			if failing == sections.EntryTUN {
				opener.Err = errors.ErrUnsupported
			} else {
				fake.Err, other = errors.ErrUnsupported, ttTUNRuns
			}
			app := ttNewTransparentApp(test, conf, opener, fake)
			if err := app.Reload(); !errors.Is(err, errors.ErrUnsupported) || !strings.HasPrefix(err.Error(), failing+": ") {
				test.Fatalf("reload = %v, want the failure of %s", err, failing)
			}
			status := ttWaitStatus(test, app, func(status entry.Status) bool { return other(status) && ttRule(status, "alpha").Running })
			if rule := ttRule(status, failing); rule.Running || rule.Tun != "" || rule.TProxy != "" || !strings.Contains(rule.Error, "unavailable; apply the config again to retry: ") {
				test.Fatalf("status of %s = %+v, want it stopped with its error", failing, rule)
			}
			if rule := ttRule(status, "alpha"); rule.Error != "" {
				test.Fatalf("status of the proxy = %+v, want no error", rule)
			}
		})
	}
}
