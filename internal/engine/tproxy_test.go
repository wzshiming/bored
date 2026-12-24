package engine

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"

	netrule "github.com/wzshiming/netflow/rule"

	systproxy "github.com/wzshiming/tproxy"
)

// ttNewTPROXYApp is an app whose TPROXY capture runs through fake.
func ttNewTPROXYApp(test *testing.T, conf *config.Config, fake *capturetest.TProxy) *testApp {
	test.Helper()
	app, _ := ttNewTUNApp(test, conf, &capturetest.TUNOpener{})
	app.tproxy = fake
	return app
}

func TestTPROXYServesBesideTheProxies(test *testing.T) {
	fake := &capturetest.TProxy{}
	app := ttNewTPROXYApp(test, &config.Config{
		NoProxy: config.NoProxy{List: []string{"10.0.0.0/8", "192.0.2.7", "example.invalid"}},
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, ""))},
	}, fake)
	target := ttHTTPTarget(test)
	status := ttStart(test, app)
	if len(status.Rules) != 2 {
		test.Fatalf("status = %+v, want the two proxies alone", status.Rules)
	}
	if runs, dialed, listens := fake.Counts(); runs != 0 || dialed != 0 || listens != 0 {
		test.Fatalf("launch ran %d captures, dialed %d and listened %d bypass sockets, want none", runs, dialed, listens)
	}
	// captures switches the TUN and TPROXY, and waits for the proxies and for what is on to run, and for nothing else.
	captures := func(tun, tproxy bool) entry.Status {
		test.Helper()
		if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled, conf.TPROXY.Enabled = tun, tproxy }); err != nil {
			test.Fatal(err)
		}
		want := []string{"alpha", "beta"}
		if tproxy {
			want = append(want, sections.EntryTPROXY)
		}
		if tun {
			want = append(want, sections.EntryTUN)
		}
		return ttWaitStatus(test, app, func(status entry.Status) bool {
			var running []string
			for _, rule := range status.Rules {
				if rule.Running {
					running = append(running, rule.Name)
				}
			}
			return len(status.Rules) == len(want) && slices.Equal(running, want)
		})
	}
	status = captures(false, true)
	want := entry.RuleStatus{Name: sections.EntryTPROXY, Kind: entry.KindTPROXY, TProxy: capturetest.Backend, Running: true}
	if got := ttRule(status, sections.EntryTPROXY); got != want {
		test.Fatalf("TPROXY = %+v, want %+v", got, want)
	}
	for _, name := range []string{"alpha", "beta"} {
		if rule := ttRule(status, name); rule.Kind != entry.KindProxy || rule.TProxy != "" || rule.Tun != "" {
			test.Fatalf("%s = %+v, want a proxy that captures nothing", name, rule)
		}
	}
	wantConfig := systproxy.Config{
		Rules: ttTPROXYRules(test, "udp->53", "tcp->53", "pass->@reserved,@local,@no_proxy", "tcp", "udp"),
		Sets:  netrule.Sets{capture.NoProxySet: {netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32")}},
	}
	if got := fake.Request(0); !reflect.DeepEqual(got, wantConfig) {
		test.Fatalf("opened TPROXY with %+v, want %+v", got, wantConfig)
	}
	data, err := json.Marshal(ttRule(status, sections.EntryTPROXY))
	if err != nil {
		test.Fatal(err)
	}
	if !strings.Contains(string(data), `"tproxy":"tt-pf"`) {
		test.Fatalf("TPROXY JSON = %s, want tproxy tt-pf", data)
	}
	// The proxies' own connections leave through the capture side's bypass sockets, which the redirection leaves alone.
	for _, name := range []string{"alpha", "beta"} {
		proxy := &url.URL{Scheme: "http", Host: ttRule(status, name).Address}
		if code, err := requestThrough(test, proxy, target.URL); err != nil || code != http.StatusOK {
			test.Fatalf("request through %s = %d, %v; want 200", name, code, err)
		}
	}
	if _, dialed, _ := fake.Counts(); dialed != 2 {
		test.Fatalf("bypass dialed %d, want each proxy's dial through it", dialed)
	}
	// Each runs without the other, whichever ran before.
	status = captures(true, false)
	if tun := ttRule(status, sections.EntryTUN); tun.Kind != entry.KindTUN || tun.Tun != capturetest.Interface || tun.TProxy != "" {
		test.Fatalf("TUN = %+v, want it on utun9", tun)
	}
	if app.tproxy.Escape().Relayed() {
		test.Fatal("the sockets of the proxies still go through the capture side with the TUN alone")
	}
	status = captures(false, true)
	if got := ttRule(status, sections.EntryTPROXY); got != want {
		test.Fatalf("TPROXY in place of the TUN = %+v, want %+v", got, want)
	}
	if runs, _, _ := fake.Counts(); runs != 2 {
		test.Fatalf("TPROXY ran %d times, want 2", runs)
	}
	status = captures(false, false)
	if app.tproxy.Escape().Relayed() {
		test.Fatal("the sockets of the proxies still go through the capture side once TPROXY is off")
	}
	if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: ttRule(status, "beta").Address}, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("request through beta once TPROXY is off = %d, %v; want 200", code, err)
	}
	if _, dialed, _ := fake.Counts(); dialed != 2 {
		test.Fatalf("bypass dialed %d once TPROXY is off, want the dial direct", dialed)
	}
}

// TestTPROXYFlowsGoByItsWay has a captured connection leave through the servers of the way TPROXY names, counted in its
// own metrics rather than in those of the proxy that names another.
func TestTPROXYFlowsGoByItsWay(test *testing.T) {
	envShuntSetenv(test, "", "")
	server := ttConnectRecorder(test)
	fake := &capturetest.TProxy{Served: make(chan capture.TProxyOptions, 1)}
	app := ttNewTPROXYApp(test, &config.Config{
		Ways:    []config.Way{{Name: "out", Hops: []config.Hop{{"http://" + server.addr}}}},
		Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))},
		TPROXY:  config.TPROXY{Enabled: true, ForwardWay: "out"},
	}, fake)
	ttStart(test, app)
	var opts capture.TProxyOptions
	select {
	case opts = <-fake.Served:
	case <-time.After(ttWait):
		test.Fatal("no TPROXY served")
	}
	const captured = "192.0.2.1:443"
	conn, err := opts.Flows.Dialer.DialContext(test.Context(), "tcp", captured)
	if err != nil {
		test.Fatal(err)
	}
	conn.Close()
	if got := server.targets(); !slices.Equal(got, []string{captured}) {
		test.Fatalf("the server of the way was asked for %q, want %s", got, captured)
	}
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		return slices.Contains(targetsOf(snapshot, sections.EntryTPROXY), captured)
	})
	if got := targetsOf(snapshot, "alpha"); len(got) != 0 {
		test.Fatalf("the targets of the proxy = %q, want none", got)
	}
}

func TestTPROXYFailureStopsItAlone(test *testing.T) {
	for _, scenario := range []struct {
		name    string
		fake    *capturetest.TProxy
		want    string
		err     string
		attempt int
	}{
		{name: "denied", fake: &capturetest.TProxy{Denied: true}, want: "TPROXY denied; apply the config again to retry", err: capture.ErrDenied.Error()},
		{name: "open failed", fake: &capturetest.TProxy{Err: errors.New("tt: no packet filter")}, want: "TPROXY failed; retrying", err: "tt: no packet filter", attempt: 1},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			app := ttNewTPROXYApp(test, &config.Config{Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, ""))}}, scenario.fake)
			target := ttHTTPTarget(test)
			ttStart(test, app)
			err := app.set(test, func(conf *config.Config) { conf.TPROXY.Enabled = true })
			if err == nil || !strings.HasPrefix(err.Error(), "tproxy: "+scenario.want) {
				test.Fatalf("Apply = %v, want %q of tproxy", err, scenario.want)
			}
			status := app.Status()
			failed := ttRule(status, sections.EntryTPROXY)
			if got := failed.Error; !strings.HasPrefix(got, scenario.want) || !strings.Contains(got, scenario.err) {
				test.Fatalf("TPROXY error = %q, want %q with %q", got, scenario.want, scenario.err)
			}
			if failed.Running || failed.TProxy != "" || app.tproxy.Escape().Relayed() {
				test.Fatalf("TPROXY = %+v and sockets relayed %v after a failed open, want neither", failed, app.tproxy.Escape().Relayed())
			}
			if failed.Attempt != scenario.attempt {
				test.Fatalf("TPROXY attempt = %d, want %d", failed.Attempt, scenario.attempt)
			}
			alpha := ttRule(status, "alpha")
			if !alpha.Running || alpha.Error != "" {
				test.Fatalf("alpha = %+v, want it running beside the failed TPROXY", alpha)
			}
			if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: alpha.Address}, target.URL); err != nil || code != http.StatusOK {
				test.Fatalf("request through alpha = %d, %v; want 200", code, err)
			}
		})
	}
}

func TestTPROXYOpensTheConfiguredCapture(test *testing.T) {
	fake := &capturetest.TProxy{}
	conf := &config.Config{
		NoProxy: config.NoProxy{List: []string{"10.0.0.0/8"}},
		UDP:     config.UDP{Mode: config.UDPModeBlock},
		TPROXY: config.TPROXY{
			Enabled: true,
			Backend: config.BackendNFTables,
			Rules:   []string{"tcp->192.168.1.1,@office", "pass->@reserved,@local,@no_proxy", "pass:udp->3478", "tcp", "udp"},
			Sets:    []config.NetworkSet{{Name: "office", Networks: []string{"172.16.0.1", "fd00::/8"}}},
		},
	}
	served := make(chan capture.TProxyOptions, 2)
	fake.Served = served
	app := ttNewTPROXYApp(test, conf, fake)
	ttStart(test, app)
	select {
	case <-served:
	case <-time.After(ttWait):
		test.Fatal("no TPROXY served")
	}
	want := systproxy.Config{
		Backend: config.BackendNFTables,
		Rules:   ttTPROXYRules(test, conf.TPROXY.Rules...),
		Sets: netrule.Sets{
			"office":           {netip.MustParsePrefix("172.16.0.1/32"), netip.MustParsePrefix("fd00::/8")},
			capture.NoProxySet: {netip.MustParsePrefix("10.0.0.0/8")},
		},
	}
	if got := fake.Request(0); !reflect.DeepEqual(got, want) {
		test.Fatalf("opened TPROXY with %+v, want %+v", got, want)
	}

	// The capture takes a change of the settings while it runs; without no_proxy networks, rules leave the set out.
	if err := app.set(test, func(conf *config.Config) {
		conf.TPROXY.Rules = nil
		conf.NoProxy.List = []string{"example.invalid"}
	}); err != nil {
		test.Fatal(err)
	}
	want = systproxy.Config{
		Backend: config.BackendNFTables,
		Rules:   ttTPROXYRules(test, "udp->53", "tcp->53", "pass->@reserved,@local", "tcp", "udp"),
		Sets:    netrule.Sets{"office": want.Sets["office"]},
	}
	if got := fake.Updated(); len(got) != 1 || !reflect.DeepEqual(got[0].Rules, want.Rules) || !reflect.DeepEqual(got[0].Sets, want.Sets) {
		test.Fatalf("updated TPROXY with %+v, want %+v", got, want)
	}
	if runs, _, _ := fake.Counts(); runs != 1 {
		test.Fatalf("TPROXY opened %d times, want it kept", runs)
	}
}

func ttTPROXYRules(test *testing.T, texts ...string) []netrule.Rule {
	test.Helper()
	rules := make([]netrule.Rule, len(texts))
	for i, text := range texts {
		rule, err := netrule.Parse(text)
		if err != nil {
			test.Fatal(err)
		}
		rules[i] = rule
	}
	return rules
}
