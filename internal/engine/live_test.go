package engine

import (
	"errors"
	"maps"
	"reflect"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tproxy"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/netflow/netset"
)

// ttRuntimes tells apart what app runs from what it starts anew, by name: a capture by itself, and a proxy or a forward by
// its address, whose port another one of port 0 does not get again.
func ttRuntimes(app *testApp) map[string]any {
	app.applyMu.Lock()
	defer app.applyMu.Unlock()
	runtimes := map[string]any{}
	for _, rule := range app.entries.Rules() {
		switch rule.Kind {
		case entry.KindTUN:
			runtimes[rule.Name] = app.tunCapture
		case entry.KindTPROXY:
			runtimes[rule.Name] = app.tproxyCapture
		default:
			runtimes[rule.Name] = rule.Address
		}
	}
	return runtimes
}

// ttSaveAndReload saves conf and reloads app with it.
func ttSaveAndReload(test *testing.T, app *testApp, conf *config.Config) {
	test.Helper()
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
}

// ttStartTUN starts app on conf, turns its TUN on, there and in conf, and returns the opener and the fake Reconfigure
// of its TUN.
func ttStartTUN(test *testing.T, conf *config.Config, err error) (*testApp, *capturetest.TUNOpener, *capturetest.Reconfigurer, *ttBypassRecorder) {
	test.Helper()
	opener := &capturetest.TUNOpener{}
	app, recorder := ttNewTUNApp(test, conf, opener)
	reconfigure := &capturetest.Reconfigurer{Err: err}
	app.reconfigureTUN = reconfigure.Reconfigure
	ttStart(test, app)
	ttEnableTUN(test, app)
	ttWaitStatus(test, app, ttTUNRuns)
	conf.TUN.Enabled = true
	return app, opener, reconfigure, recorder
}

func TestReloadUpdatesTheTUNInPlace(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, ""))}}
	app, opener, reconfigure, _ := ttStartTUN(test, conf, nil)
	runtimes := ttRuntimes(app)
	changes := []struct {
		name  string
		apply func()
	}{
		{name: "tun.rules", apply: func() { conf.TUN.Rules = []string{"pass->11.0.0.0/8", "tcp", "udp"} }},
		{name: "tun.sets", apply: func() {
			conf.TUN.Rules = []string{"pass->@office", "tcp", "udp"}
			conf.TUN.Sets = []config.NetworkSet{{Name: "office", Networks: []string{"12.0.0.0/8"}}}
		}},
	}
	for index, change := range changes {
		change.apply()
		ttSaveAndReload(test, app, conf)
		want := tun.PlanOf(conf.TUN, capture.Facts{}).Device
		calls := reconfigure.Calls()
		if len(calls) != index+1 || !reflect.DeepEqual(calls[index], want) {
			test.Fatalf("after changing %s Reconfigure got %+v, want %d calls, the last with %+v", change.name, calls, index+1, want)
		}
		if opened, closed := opener.Calls(), opener.Device(0).Closed(); opened != 1 || closed {
			test.Fatalf("after changing %s: open calls = %d, device closed = %v; want the device kept", change.name, opened, closed)
		}
		// The proxies keep running, their bypass on the routes the TUN holds now.
		if got, want := app.tunRoutes.Load(), netset.PrefixesOf(want.Routes...); !got.Equal(want) {
			test.Fatalf("after changing %s the bypass keeps %v out of the TUN, want %v", change.name, got, want)
		}
		if after := ttRuntimes(app); !maps.Equal(after, runtimes) {
			test.Fatalf("after changing %s the runtimes are %v, want %v: nothing restarts", change.name, after, runtimes)
		}
		ttWaitStatus(test, app, func(status entry.Status) bool {
			return ttTUNRuns(status) && ttRule(status, "alpha").Running && ttRule(status, "beta").Running
		})
	}
	// The same settings again change nothing.
	ttSaveAndReload(test, app, conf)
	if calls := reconfigure.Calls(); len(calls) != len(changes) {
		test.Fatalf("an unchanged reload reconfigured the TUN: %d calls, want %d", len(calls), len(changes))
	}

	// What the TUN cannot change in place opens it again, as before.
	conf.TUN.MTU = 1400
	ttSaveAndReload(test, app, conf)
	ttWaitUntil(test, "the TUN to reopen after changing tun.mtu", func() bool { return opener.Calls() == 2 })
	ttWaitUntil(test, "the previous device to close", opener.Device(0).Closed)
	if calls := reconfigure.Calls(); len(calls) != len(changes) {
		test.Fatalf("changing tun.mtu reconfigured the TUN: %d calls, want %d", len(calls), len(changes))
	}
	if got := opener.Request(1); got.MTU != 1400 {
		test.Fatalf("reopened the TUN with MTU %d, want 1400", got.MTU)
	}
	ttWaitStatus(test, app, ttTUNRuns)
}

func TestReloadReopensTheTUNWhenItsUpdateFails(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}
	app, opener, reconfigure, _ := ttStartTUN(test, conf, errors.New("tt: the helper refused"))
	conf.TUN.Rules = []string{"pass->11.0.0.0/8", "tcp", "udp"}
	ttSaveAndReload(test, app, conf)
	// The update failed: the TUN opens again with the new settings, as any change of them did before.
	if calls := reconfigure.Calls(); len(calls) != 1 {
		test.Fatalf("Reconfigure calls = %d, want 1", len(calls))
	}
	ttWaitUntil(test, "the TUN to reopen", func() bool { return opener.Calls() == 2 })
	ttWaitUntil(test, "the previous device to close", opener.Device(0).Closed)
	if got, want := opener.Request(1), tun.PlanOf(conf.TUN, capture.Facts{}).Device; !reflect.DeepEqual(got, want) {
		test.Fatalf("reopened the TUN with %+v, want %+v", got, want)
	}
	ttWaitStatus(test, app, ttTUNRuns)
}

func TestReloadUpdatesTheTPROXYCaptureInPlace(test *testing.T) {
	for _, scenario := range []struct {
		name string
		err  error
	}{
		{name: "updated"},
		{name: "update failed", err: errors.New("tt: nft refused the rules")},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			fake := &capturetest.TProxy{UpdateErr: scenario.err}
			conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}
			app := ttNewTPROXYApp(test, conf, fake)
			ttStart(test, app)
			running := func(status entry.Status) bool {
				rule := ttRule(status, sections.EntryTPROXY)
				return rule.Running && rule.TProxy == capturetest.Backend && ttRule(status, "alpha").Running
			}
			conf.TPROXY.Enabled = true
			ttSaveAndReload(test, app, conf)
			ttWaitStatus(test, app, running)
			proxy := ttRuntimes(app)["alpha"]
			conf.TPROXY.Rules = []string{"udp->53", "tcp->53", "pass->@reserved,@local,@office", "tcp", "udp"}
			conf.TPROXY.Sets = []config.NetworkSet{{Name: "office", Networks: []string{"172.16.0.0/12"}}}
			ttSaveAndReload(test, app, conf)
			want := tproxy.PlanOf(conf.TPROXY, capture.Facts{}).Config
			if scenario.err == nil {
				if updates := fake.Updated(); len(updates) != 1 || !reflect.DeepEqual(updates[0].Rules, want.Rules) || !reflect.DeepEqual(updates[0].Sets, want.Sets) {
					test.Fatalf("updates %+v, want one with %+v", updates, want)
				}
				if runs, _, _ := fake.Counts(); runs != 1 {
					test.Fatalf("capture runs = %d, want the capture kept", runs)
				}
				ttWaitStatus(test, app, running)
				if ttRuntimes(app)["alpha"] != proxy {
					test.Fatal("the proxy restarted with the rules of TPROXY")
				}
				// A change of the backend opens the capture again.
				conf.TPROXY.Backend = config.BackendNFTables
				ttSaveAndReload(test, app, conf)
				ttWaitUntil(test, "the capture to reopen", func() bool { runs, _, _ := fake.Counts(); return runs == 2 })
				ttWaitStatus(test, app, running)
				if updates := fake.Updated(); len(updates) != 1 {
					test.Fatalf("a change of the backend updated the capture: %+v", updates)
				}
				if got := fake.Request(1); got.Backend != config.BackendNFTables {
					test.Fatalf("reopened the capture with backend %q", got.Backend)
				}
				return
			}
			// The helper kept the rules of before; the capture opens again with the new ones.
			ttWaitUntil(test, "the capture to reopen", func() bool { runs, _, _ := fake.Counts(); return runs == 2 })
			ttWaitStatus(test, app, running)
			if got := fake.Request(1); !reflect.DeepEqual(got, want) {
				test.Fatalf("reopened the capture with %+v, want %+v", got, want)
			}
		})
	}
}

// TestCaptureIsTurnedOffByItsSwitch turns the TUN off and on again with its settings kept.
func TestCaptureIsTurnedOffByItsSwitch(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}, TUN: config.TUN{MTU: 1400}}
	app, opener, _, _ := ttStartTUN(test, conf, nil)
	conf.TUN.Enabled = false
	ttSaveAndReload(test, app, conf)
	status := app.Status()
	if len(status.Rules) != 1 || !ttRule(status, "alpha").Running {
		test.Fatalf("status with the TUN off = %+v, want the proxy alone running", status.Rules)
	}
	if !opener.Device(0).Closed() {
		test.Fatal("the TUN that was turned off is still open")
	}
	conf.TUN.Enabled = true
	ttSaveAndReload(test, app, conf)
	ttWaitStatus(test, app, ttTUNRuns)
	if calls := opener.Calls(); calls != 2 || opener.Request(1).MTU != 1400 {
		test.Fatalf("open calls = %d, the last with %+v; want 2 with the settings kept", calls, opener.Request(calls-1))
	}
}
