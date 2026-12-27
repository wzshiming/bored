package engine

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/sections"
)

func TestReloadConfiguresGeoIP(test *testing.T) {
	app := newTestApp(test, &config.Config{GeoIP: config.GeoIP{ASN: "iptoasn-ip2asn-asn", Download: config.Download{Interval: config.Duration(6 * time.Hour)}}})
	want := geoip.Settings{
		CountrySource: config.Default().GeoIP.Country,
		ASNSource:     "iptoasn-ip2asn-asn",
		DownloadPath:  filepath.Join(app.dir, "cache", "iplocation-downloads"),
		CachePath:     filepath.Join(app.dir, "cache", "iplocation"),
	}
	// The databases of want are downloaded, just now so that none is asked for.
	urls, err := want.URLs()
	if err != nil {
		test.Fatal(err)
	}
	if err := os.MkdirAll(want.DownloadPath, 0o755); err != nil {
		test.Fatal(err)
	}
	meta := []byte(`{"checked":"` + time.Now().UTC().Format(time.RFC3339) + `"}`)
	var asns bytes.Buffer
	packed := gzip.NewWriter(&asns)
	if _, err := packed.Write([]byte("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n")); err != nil {
		test.Fatal(err)
	}
	if err := packed.Close(); err != nil {
		test.Fatal(err)
	}
	for _, url := range urls {
		data := []byte("134744064,134744319,US\n")
		if strings.HasSuffix(url, ".gz") {
			data = asns.Bytes()
		}
		if err := os.WriteFile(want.File(url), data, 0o644); err != nil {
			test.Fatal(err)
		}
		if err := os.WriteFile(want.File(url)+".meta", meta, 0o644); err != nil {
			test.Fatal(err)
		}
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	addr := netip.MustParseAddr("8.8.8.8")
	if where, err := app.geo.Locate(context.Background(), addr); err != nil || where.Country != "US" || where.ASN != 15169 {
		test.Fatalf("Locate = %+v, %v, want it in the databases downloaded", where, err)
	}
	if _, err := os.Stat(filepath.Join(want.CachePath, "iptoasn.com")); err != nil {
		test.Fatalf("the databases are not unpacked in the cache: %v", err)
	}
	// An address resolves to itself where resolving names is on, which it is unless set.
	if addrs, err := app.geo.ResolveHost(context.Background(), addr.String()); err != nil || len(addrs) != 1 || addrs[0].Unmap() != addr {
		test.Fatalf("ResolveHost = %v, %v, want %s", addrs, err, addr)
	}

	if err := app.store.Save(&config.Config{GeoIP: config.GeoIP{Enabled: new(false)}}); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	if _, err := app.geo.Locate(context.Background(), addr); !errors.Is(err, geoip.ErrDisabled) {
		test.Fatalf("Locate after disabling = %v, want ErrDisabled", err)
	}
	if _, err := app.geo.ResolveHost(context.Background(), addr.String()); !errors.Is(err, geoip.ErrNamesDisabled) {
		test.Fatalf("ResolveHost after disabling = %v, want ErrNamesDisabled", err)
	}
}

func TestReloadKeepsUnchangedForwardConnections(test *testing.T) {
	target := startEchoServer(test)
	conf := &config.Config{
		Proxies:  []config.Proxy{{Name: "b", Listen: ttLoopback(0)}},
		Forwards: []config.Forward{{Name: "a", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}},
	}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	before := app.Status()
	forward, proxy := ttRule(before, "a"), ttRule(before, "b")
	connection, err := net.DialTimeout("tcp", forward.Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	reader := bufio.NewReader(connection)
	assertTunnelEcho(test, connection, reader, "before reload\n")
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	assertTunnelEcho(test, connection, reader, "after identical reload\n")
	if address := app.ruleAddress("a"); address != forward.Address {
		test.Fatalf("identical reload changed a's address: got %q, want %q", address, forward.Address)
	}
	available := occupyPort(test)
	testutil.Put(&conf.Proxies, "b", config.Proxy{Listen: config.Address(available.Addr().String())})
	if err := available.Close(); err != nil {
		test.Fatal(err)
	}
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	assertTunnelEcho(test, connection, reader, "after changing b\n")
	after := app.Status()
	if len(after.Rules) != 2 || after.Rules[0].Name != "b" || after.Rules[1].Name != "a" {
		test.Fatalf("order after reload: %+v, want the proxy before the forward", after.Rules)
	}
	if !after.Rules[1].Running || after.Rules[1].Address != forward.Address {
		test.Fatalf("changing b replaced a's listener: before=%+v, after=%+v", forward, after.Rules[1])
	}
	assertListenerClosed(test, proxy.Address)
	if !after.Rules[0].Running || after.Rules[0].Address != available.Addr().String() {
		test.Fatalf("changed proxy listener: %+v", after.Rules[0])
	}
	client, err := net.DialTimeout("tcp", after.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer client.Close()
	if connections := app.metrics.Connections("a"); len(connections) != 1 {
		test.Fatalf("unchanged forward lost its live connection: %+v", connections)
	}
}

// TestReloadReplacesTheTargetOfAForward has the forward keep listening and the connection of before go on to the target it
// has, while the next one goes to the new target.
func TestReloadReplacesTheTargetOfAForward(test *testing.T) {
	firstTarget, secondTarget := startEchoServer(test), startEchoServer(test)
	forwardTo := func(target net.Listener) []config.Forward {
		return []config.Forward{{Name: "a", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}}
	}
	app := newTestApp(test, &config.Config{Forwards: forwardTo(firstTarget)})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	address := app.ruleAddress("a")
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	assertTunnelEcho(test, connection, connection, "first target\n")
	if err := app.set(test, func(conf *config.Config) { conf.Forwards = forwardTo(secondTarget) }); err != nil {
		test.Fatal(err)
	}
	firstTarget.Close()
	assertTunnelEcho(test, connection, connection, "still the first target\n")
	status := app.Status()
	if status.Rules[0].Target != secondTarget.Addr().String() || status.Rules[0].Address != address {
		test.Fatalf("changed forward target/listener: %+v", status.Rules[0])
	}
	replacement, err := net.DialTimeout("tcp", status.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer replacement.Close()
	assertTunnelEcho(test, replacement, replacement, "second target\n")
}

func TestReloadNoProxyChangeKeepsTheListenersAndTheirConnections(test *testing.T) {
	target := startMultiEchoServer(test)
	app := newTestApp(test, &config.Config{
		Proxies:  []config.Proxy{{Name: "p", Listen: ttLoopback(0)}},
		Forwards: []config.Forward{{Name: "a", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	before := app.ruleAddress("a")
	forward, err := net.DialTimeout("tcp", before, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer forward.Close()
	assertTunnelEcho(test, forward, forward, "forward before no_proxy change\n")
	proxy, err := net.DialTimeout("tcp", app.ruleAddress("p"), time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer proxy.Close()
	if err := proxy.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		test.Fatal(err)
	}
	address := target.Addr().String()
	if _, err := io.WriteString(proxy, "CONNECT "+address+" HTTP/1.1\r\nHost: "+address+"\r\n\r\n"); err != nil {
		test.Fatal(err)
	}
	reader := bufio.NewReader(proxy)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		test.Fatal(err)
	}
	defer response.Body.Close()
	if response.Proto != "HTTP/1.1" || response.StatusCode != http.StatusOK {
		test.Fatalf("CONNECT response = %s %s, want HTTP/1.1 200", response.Proto, response.Status)
	}
	assertTunnelEcho(test, proxy, reader, "proxy before no_proxy change\n")
	if err := app.set(test, func(conf *config.Config) { conf.NoProxy.List = []string{"example.invalid"} }); err != nil {
		test.Fatal(err)
	}
	assertTunnelEcho(test, proxy, reader, "proxy after no_proxy change\n")
	if address := app.ruleAddress("p"); address != proxy.RemoteAddr().String() {
		test.Fatalf("no_proxy changed the address of the proxy: got %q, want %q", address, proxy.RemoteAddr())
	}
	assertTunnelEcho(test, forward, forward, "forward after no_proxy change\n")
	if address := app.ruleAddress("a"); address != before {
		test.Fatalf("no_proxy changed forward address: got %q, want %q", address, before)
	}
}

func TestReloadRestartsNotRunningProxy(test *testing.T) {
	occupied := occupyPort(test)
	app := newTestApp(test, &config.Config{Proxies: []config.Proxy{
		{Name: "occupied", Listen: config.Address(occupied.Addr().String())},
		{Name: "running", Listen: ttLoopback(0)},
	}})
	if err := app.Reload(); err == nil || !strings.HasPrefix(err.Error(), "occupied: ") {
		test.Fatalf("initial reload error = %v", err)
	}
	if status := app.Status(); status.Rules[0].Running || !status.Rules[1].Running {
		test.Fatalf("initial bind failure status: %+v", status)
	}
	if err := occupied.Close(); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	if status := app.Status(); !status.Rules[0].Running || status.Rules[0].Error != "" {
		test.Fatalf("reload did not restart the failed proxy: %+v", status)
	}
}

func TestReloadRetainsStatsAcrossReload(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: ttLoopback(0)}, {Name: "b", Listen: ttLoopback(0)}}}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	target := ttHTTPTarget(test)
	for _, rule := range app.Status().Rules {
		if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: rule.Address}, target.URL); err != nil || code != http.StatusOK {
			test.Fatalf("proxy %q response = %d, %v; want 200", rule.Name, code, err)
		}
	}
	before := waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 2 {
			return false
		}
		for _, rule := range snapshot.Rules {
			if rule.Stats.Total != 1 || rule.Stats.Active != 0 || len(rule.Targets) != 1 || rule.Targets[0].Stats.Active != 0 {
				return false
			}
		}
		return true
	})
	testutil.Put(&conf.Proxies, "c", value.Get(conf.Proxies, "a"))
	testutil.Drop(&conf.Proxies, "a")
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	for _, name := range []string{"renamed", "unchanged"} {
		test.Run(name, func(test *testing.T) {
			if err := app.Reload(); err != nil {
				test.Fatal(err)
			}
			snapshot := gather(test, app.metrics)
			if len(snapshot.Rules) != 2 || snapshot.Rules[0].Name != "b" || snapshot.Rules[1].Name != "c" {
				test.Fatalf("unexpected proxies after reload: %+v", snapshot.Rules)
			}
			renamed := snapshot.Rules[1]
			if renamed.Stats.Total != 0 || renamed.Stats.Up != 0 || renamed.Stats.Down != 0 || renamed.Stats.Dials != 0 || len(renamed.Targets) != 0 {
				test.Fatalf("renamed proxy retained statistics: %+v", renamed)
			}
			retained, previous := snapshot.Rules[0], before.Rules[1]
			if retained.Stats.Total != previous.Stats.Total || retained.Stats.Up != previous.Stats.Up ||
				retained.Stats.Down != previous.Stats.Down || retained.Stats.Dials != previous.Stats.Dials ||
				len(retained.Targets) != 1 || retained.Targets[0].Stats.Total != previous.Targets[0].Stats.Total {
				test.Fatalf("unchanged proxy lost statistics: before=%+v, after=%+v", previous, retained)
			}
		})
	}
}

func TestReloadPreservesGenerationOnInvalidConfig(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{{Name: "direct", Listen: ttLoopback(0)}}}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	before := app.Status()
	for _, contents := range []string{
		"proxies: [",
		"proxies:\n- {name: '', listen: 127.0.0.1:0}\n",
		"proxies:\n- {name: direct}\n",
		"proxies:\n- {name: direct, listen: 127.0.0.1:0, forward_way: gone}\n",
		"proxies:\n- {name: direct, listen: 127.0.0.1:0, port: 1080}\n",
		"rules:\n  - name: direct\n",
	} {
		if err := app.store.SaveRaw([]byte(contents)); err != nil {
			test.Fatal(err)
		}
		err := app.Reload()
		if err == nil {
			test.Fatalf("invalid hand-edited config accepted: %s", contents)
		}
		after := app.Status()
		if len(after.Rules) != 1 || after.Rules[0] != before.Rules[0] {
			test.Fatalf("invalid config replaced live generation: %+v", after)
		}
	}
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
}

func TestReloadBindFailuresRetryIndependently(test *testing.T) {
	occupied := occupyPort(test)
	app := newTestApp(test, &config.Config{Proxies: []config.Proxy{
		{Name: "occupied", Listen: config.Address(occupied.Addr().String())},
		{Name: "running", Listen: ttLoopback(0)},
	}})
	started := time.Now()
	err := app.Reload()
	if err == nil || !strings.HasPrefix(err.Error(), "occupied: ") {
		test.Fatalf("reload error = %v", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		test.Fatalf("local failure took %s", elapsed)
	}
	status := app.Status()
	if status.Rules[0].Running || status.Rules[0].Attempt < 1 || status.Rules[0].Error == "" || !status.Rules[1].Running {
		test.Fatalf("bind failure status: %+v", status)
	}
	ttWaitStatus(test, app, func(status entry.Status) bool { return status.Rules[0].Attempt >= 2 })
	occupied.Close()
	status = ttWaitStatus(test, app, func(status entry.Status) bool { return status.Rules[0].Running })
	if status.Rules[0].Attempt != 0 || status.Rules[0].Error != "" || status.Rules[0].Address != occupied.Addr().String() {
		test.Fatalf("retry did not recover: %+v", status)
	}
}

func TestReloadAlertsOnceOnBindFailure(test *testing.T) {
	if os.Getenv("BORED_TEST_OCCUPIED_EPISODE") != "" {
		occupied := occupyPort(test)
		app := newTestApp(test, &config.Config{Proxies: []config.Proxy{
			{Name: "occupied", Listen: config.Address(occupied.Addr().String())},
		}})
		if err := app.Reload(); err == nil {
			test.Fatal("reload bound an occupied port")
		}
		ttWaitStatus(test, app, func(status entry.Status) bool { return status.Rules[0].Attempt >= 3 })
		occupied.Close()
		ttWaitStatus(test, app, func(status entry.Status) bool { return status.Rules[0].Running })
		return
	}
	// The logger writes to the process's stderr, so the episode runs in a child test binary.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+test.Name()+"$", "-test.count=1", "-test.timeout=20s")
	command.WaitDelay = time.Second
	command.Env = append(os.Environ(), "BORED_TEST_OCCUPIED_EPISODE=1")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	if err := command.Run(); err != nil {
		test.Fatalf("episode child: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	var errorLines, warnLines, infoLines []string
	for _, line := range strings.Split(stderr.String(), "\n") {
		if !strings.Contains(line, " rule=occupied") {
			continue
		}
		switch {
		case strings.Contains(line, " level=ERROR "):
			errorLines = append(errorLines, line)
		case strings.Contains(line, " level=WARN "):
			warnLines = append(warnLines, line)
		case strings.Contains(line, " level=INFO "):
			infoLines = append(infoLines, line)
		}
	}
	if len(errorLines) != 1 || len(warnLines) < 2 || len(infoLines) != 1 {
		test.Fatalf("the occupied proxy logged %d ERROR, %d WARN and %d INFO lines, want 1 ERROR, >= 2 WARN and 1 INFO:\n%s", len(errorLines), len(warnLines), len(infoLines), stderr.String())
	}
	first := errorLines[0]
	start, end := strings.Index(first, " msg="), strings.Index(first, " err=")
	if start < 0 || end < start || !strings.Contains(first, " attempt=1 ") {
		test.Fatalf("first failure = %q, want msg, err and attempt=1", first)
	}
	msg := first[start:end]
	for _, line := range warnLines {
		if !strings.Contains(line, msg) || !strings.Contains(line, " err=") || !strings.Contains(line, " attempt=") ||
			strings.Contains(line, " attempt=1 ") || !strings.Contains(line, " backoff=") {
			test.Fatalf("retry = %q, want%s with err, attempt >= 2 and backoff", line, msg)
		}
	}
	if strings.Contains(infoLines[0], " attempt=") {
		test.Fatalf("recovery = %q, want a bound address", infoLines[0])
	}
}

func TestReloadSharedDeadlineAndFirstEvent(test *testing.T) {
	// began is when the first of those that hang began to: what comes before is no part of the deadline.
	began := make(chan time.Time, 1)
	bridger := &testListenBridger{listen: func(ctx context.Context, address string) (net.Listener, error) {
		select {
		case began <- time.Now():
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	useTestListenBridger(test, "slow", bridger)
	var dropped atomic.Int32
	useTestListenBridger(test, "dropped", &testListenBridger{listen: func(ctx context.Context, address string) (net.Listener, error) {
		if dropped.Add(1) == 1 {
			return &droppedListener{}, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	occupied := occupyPort(test)
	// In the order of their names, so that those that hang are waited for before the others.
	app := newTestApp(test, &config.Config{Proxies: []config.Proxy{
		{Name: "hung-one", Listen: "0.0.0.0:0", ListenWay: "one"},
		{Name: "hung-two", Listen: "0.0.0.0:0", ListenWay: "two"},
		{Name: "occupied", Listen: config.Address(occupied.Addr().String())},
		{Name: "reset", Listen: "0.0.0.0:0", ListenWay: "dropped"},
		{Name: "running", Listen: ttLoopback(0)},
	}, Ways: []config.Way{
		{Name: "one", Hops: []config.Hop{{"slow://one"}}}, {Name: "two", Hops: []config.Hop{{"slow://two"}}}, {Name: "dropped", Hops: []config.Hop{{"dropped://one"}}},
	}})
	started := time.Now()
	err := app.Reload()
	returned := time.Now()
	// Two seconds for all of them: one for each that hangs would be four.
	if whole, waited := returned.Sub(started), returned.Sub(<-began); whole < 1900*time.Millisecond || waited > 3500*time.Millisecond {
		test.Fatalf("shared deadline took %s, %s of it once they hung", whole, waited)
	}
	if err == nil || !strings.HasPrefix(err.Error(), "occupied: ") || strings.Contains(err.Error(), "reset: ") || strings.Contains(err.Error(), "hung-") {
		test.Fatalf("first-attempt errors = %v", err)
	}
	status := app.Status()
	for _, rule := range status.Rules[:2] {
		if rule.Running || rule.Attempt != 0 || rule.Error != "" || !rule.Remote {
			test.Fatalf("unresolved proxy: %+v", rule)
		}
	}
	if status.Rules[3].Running || status.Rules[3].Attempt != 1 || status.Rules[3].Error == "" || status.Rules[3].Address != "0.0.0.0:12345" || !status.Rules[4].Running {
		test.Fatalf("later events not reflected in status: %+v", status)
	}
	if err := app.store.Save(&config.Config{}); err != nil {
		test.Fatal(err)
	}
	started = time.Now()
	if err := app.Reload(); err != nil || time.Since(started) >= time.Second {
		test.Fatalf("canceling pending listens did not finish promptly: %v", err)
	}
}

func TestStopCancelsMetrics(test *testing.T) {
	a := New(test.TempDir())
	done := make(chan struct{})
	go func() {
		a.metrics.Run(a.ctx)
		close(done)
	}()
	a.Stop()
	select {
	case <-done:
	case <-time.After(time.Second):
		test.Fatal("metrics ticker did not stop")
	}
}

// The proxies come before the forwards, each by name, then TPROXY and the TUN; what is turned off is not among them.
func TestRulesOfAreInOrder(test *testing.T) {
	conf := &config.Config{
		Proxies: []config.Proxy{
			testutil.Named("office", ttHTTPProxy(0, "out")), testutil.Named("browser", ttHTTPProxy(0, "")), {Name: "off", Listen: ttLoopback(0), Enabled: new(false)},
		},
		Forwards: []config.Forward{
			{Name: "web", Listen: ttLoopback(0), Forward: "192.0.2.1:80"}, {Name: "database", Listen: ttLoopback(0), Forward: "192.0.2.1:5432", ForwardWay: "out"},
			{Name: "none", Listen: ttLoopback(0), Forward: "192.0.2.1:1", Enabled: new(false)},
		},
		TUN:    config.TUN{Enabled: true, ForwardWay: "out"},
		TPROXY: config.TPROXY{Enabled: true},
		Ways:   []config.Way{{Name: "out", Hops: []config.Hop{{"far"}}}},
		// The hops of the rules are the URLs of the servers.
		Servers: []config.Server{{Name: "far", URLs: config.Hop{"socks5://192.0.2.1:1080"}}},
	}
	if err := sections.Resolve(conf); err != nil {
		test.Fatal(err)
	}
	var got []string
	for _, r := range rulesOf(conf) {
		text := string(r.Kind) + " " + r.Name
		for _, hop := range r.Way.Hops {
			text += " " + strings.Join(hop, "|")
		}
		got = append(got, text)
	}
	const hop = " socks5://192.0.2.1:1080"
	want := []string{"proxy office" + hop, "proxy browser", "forward web", "forward database" + hop, "tproxy tproxy", "tun tun" + hop}
	if !slices.Equal(got, want) {
		test.Fatalf("rules = %q, want %q", got, want)
	}
}

// assertFingerprints checks that change changes the fingerprints of what conf returns for changed alone.
func assertFingerprints(test *testing.T, conf func() *config.Config, change func(*config.Config), changed ...string) {
	test.Helper()
	after := conf()
	change(after)
	before, now := fingerprintsFor(test, conf()), fingerprintsFor(test, after)
	var got []string
	for name := range before {
		if before[name] != now[name] {
			got = append(got, name)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, changed) {
		test.Errorf("concerns %q, want %q", got, changed)
	}
}

// Changing the udp options concerns the proxies, whose SOCKS5 listeners follow them, and leaves the forwards.
func TestFingerprintsFoldUDPIntoProxies(test *testing.T) {
	assertFingerprints(test, func() *config.Config {
		return &config.Config{
			Proxies:  []config.Proxy{testutil.Named("proxy", ttHTTPProxy(0, ""))},
			Forwards: []config.Forward{{Name: "forward", Listen: ttLoopback(0), Forward: "127.0.0.1:5432"}},
		}
	}, func(conf *config.Config) { conf.UDP.Mode = config.UDPModeDirect }, "proxy")
}

// What is on by default runs on when its key says so, and an IP family turned off concerns the captures alone.
func TestFingerprintsTellNoSwitchFromItsDefault(test *testing.T) {
	fingerprints := func(enabled, ipv6 *bool) map[string]string {
		return fingerprintsFor(test, &config.Config{
			Proxies:  []config.Proxy{{Name: "alpha", Listen: ttLoopback(0), Enabled: enabled}},
			Forwards: []config.Forward{{Name: "beta", Listen: ttLoopback(0), Forward: "127.0.0.1:5432", Enabled: enabled}},
			TUN:      config.TUN{Enabled: true},
			TPROXY:   config.TPROXY{Enabled: true},
			IP:       config.IP{IPv6: config.Switch{Enabled: ipv6}},
		})
	}
	unset, set, off := fingerprints(nil, nil), fingerprints(new(true), new(true)), fingerprints(nil, new(false))
	if len(unset) != 4 || !maps.Equal(unset, set) {
		test.Errorf("fingerprints %q once enabled is written, want them left as %q", set, unset)
	}
	for _, name := range []string{"alpha", "beta"} {
		if off[name] != unset[name] {
			test.Errorf("fingerprint of %s changed without IPv6: %q after %q", name, off[name], unset[name])
		}
	}
	for _, name := range []string{sections.EntryTUN, sections.EntryTPROXY} {
		if off[name] == unset[name] {
			test.Errorf("fingerprint of %s without IPv6 is still %q", name, off[name])
		}
	}
	none := fingerprints(new(false), nil)
	if len(none) != 2 || none["alpha"] != "" || none["beta"] != "" {
		test.Errorf("fingerprints %q of a proxy and a forward turned off, want those of the captures alone", none)
	}
}

// A capture changes with the way of the resolver it answers by, and not with one no resolver of its asks through.
func TestFingerprintsChangeTheCaptureWithTheWayOfItsResolver(test *testing.T) {
	conf := func(tunDNS string) func() *config.Config {
		return func() *config.Config {
			return &config.Config{
				Proxies: []config.Proxy{testutil.Named("alpha", ttHTTPProxy(0, "")), testutil.Named("beta", ttHTTPProxy(0, "beta"))},
				Ways:    []config.Way{{Name: "beta"}},
				TUN:     config.TUN{Enabled: true, DNS: tunDNS},
				DNS: config.DNS{Default: "far", Resolvers: []config.Resolver{
					{Name: "far", Servers: []string{"192.0.2.53"}, ForwardWay: "beta"}, {Name: "near", Servers: []string{"192.0.2.53"}, Direct: true},
				}},
			}
		}
	}
	change := func(conf *config.Config) {
		testutil.Put(&conf.Ways, "beta", config.Way{Hops: []config.Hop{{"socks5://192.0.2.1:1080"}}})
	}
	assertFingerprints(test, conf(""), change, "beta", "tun")
	assertFingerprints(test, conf("near"), change, "beta")
}

// What a rule goes by concerns it when it changes, however far its way names it: a server, the way of a route and the
// resolver of a way. The others are left alone.
func TestFingerprintsFollowTheWay(test *testing.T) {
	conf := func() *config.Config {
		return &config.Config{
			Proxies: []config.Proxy{
				testutil.Named("direct", ttHTTPProxy(0, "")), testutil.Named("routed", ttHTTPProxy(0, "routed")), testutil.Named("through", ttHTTPProxy(0, "through")),
			},
			Forwards: []config.Forward{
				{Name: "plain", Listen: ttLoopback(0), Forward: "192.0.2.1:80", ForwardWay: "through"},
				{Name: "resolved", Listen: ttLoopback(0), Forward: "nas.example:80", ForwardWay: "resolved"},
				{Name: "remote", Listen: "0.0.0.0:80", ListenWay: "entrance", Forward: "192.0.2.1:80"},
			},
			Ways: []config.Way{
				{Name: "through", Hops: []config.Hop{{"far"}}},
				{Name: "entrance", Hops: []config.Hop{{"gate"}}},
				{Name: "resolved", Hops: []config.Hop{{"socks5://192.0.2.9:1080"}}, DNS: "near"},
				{Name: "routed", Routes: []config.Route{{ForwardWay: "resolved"}}},
			},
			Servers: []config.Server{{Name: "far", URLs: config.Hop{"gate"}}, {Name: "gate", URLs: config.Hop{"socks5://192.0.2.1:1080"}}},
			DNS:     config.DNS{Default: "near", Resolvers: []config.Resolver{{Name: "near", Servers: []string{"192.0.2.53"}}}},
		}
	}
	for _, scenario := range []struct {
		name    string
		change  func(*config.Config)
		changed []string
	}{
		{"nothing", func(*config.Config) {}, nil},
		{"a server", func(conf *config.Config) {
			testutil.Put(&conf.Servers, "gate", config.Server{URLs: config.Hop{"socks5://192.0.2.2:1080"}})
		}, []string{"plain", "remote", "through"}},
		{"what a listen way has beside its hops", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "entrance", config.Way{Hops: []config.Hop{{"gate"}}, DNS: "near", Routes: []config.Route{{Action: config.ActionReject}}})
		}, nil},
		{"the listen way", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "entrance", config.Way{Hops: []config.Hop{{"ssh://192.0.2.7:22"}}})
		}, []string{"remote"}},
		{"the way of a route", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "resolved", config.Way{Hops: []config.Hop{{"socks5://192.0.2.8:1080"}}, DNS: "near"})
		}, []string{"resolved", "routed"}},
		{"a resolver", func(conf *config.Config) {
			testutil.Put(&conf.DNS.Resolvers, "near", config.Resolver{Servers: []string{"192.0.2.54"}})
		}, []string{"resolved", "routed"}},
		// The queries of the ways that resolve go by udp.
		{"udp", func(conf *config.Config) { conf.UDP.Mode = config.UDPModeDirect }, []string{"direct", "resolved", "routed", "through"}},
		{"a capture turned on", func(conf *config.Config) { conf.TUN.Enabled = true }, []string{"direct", "plain", "remote", "resolved", "routed", "through"}},
	} {
		test.Run(scenario.name, func(test *testing.T) { assertFingerprints(test, conf, scenario.change, scenario.changed...) })
	}
}

// TestCountedOf has the statistics of a rule kept by the hops of its way and of its routes, each with the hop it is
// dialed through, and by its routes, which differ for any other.
func TestCountedOf(test *testing.T) {
	routes := []config.Route{{Hops: []config.Hop{{"socks5://after:1"}}}, {ForwardWay: "other", Hops: []config.Hop{{"socks5://far:1"}, {"socks5://near:1"}}}}
	r := rule{Name: "a", Hops: []config.Hop{{"ssh://listen:22"}}, Way: config.Way{Hops: []config.Hop{{"socks5://exit:1", "socks5://spare:1"}}, Routes: routes}}
	got := countedOf([]rule{r}, &config.Config{})[0]
	if want := []metrics.Node{{URLs: []string{"ssh://listen:22"}, Parent: -1}}; got.Name != "a" || got.Forks || !reflect.DeepEqual(got.Listen, want) {
		test.Errorf("countedOf = %+v, want a listening through %+v", got, want)
	}
	if want := []metrics.Node{
		{URLs: []string{"socks5://exit:1", "socks5://spare:1"}, Parent: -1},
		{URLs: []string{"socks5://after:1"}, Parent: 0},
		{URLs: []string{"socks5://far:1"}, Parent: 3},
		{URLs: []string{"socks5://near:1"}, Parent: -1},
	}; !reflect.DeepEqual(got.Way, want) {
		test.Errorf("the hops of the way = %+v, want %+v", got.Way, want)
	}
	r.Way.Hops = nil
	if same := countedOf([]rule{r}, &config.Config{})[0]; !same.Forks || same.Routes != got.Routes {
		test.Errorf("countedOf without hops = %+v, want the same routes, which it forks into", same)
	}
	r.Way.Routes = append(routes, config.Route{Action: config.ActionReject})
	if other := countedOf([]rule{r}, &config.Config{})[0]; other.Routes == got.Routes {
		test.Errorf("other routes are the same: %s", other.Routes)
	}
}

// TestDefaultIsWhatIsLeftOut has a reload between a file that leaves its settings out and one that writes the defaults
// start nothing anew, and replace nothing.
func TestDefaultIsWhatIsLeftOut(test *testing.T) {
	fill := func(conf *config.Config) *config.Config {
		conf.Ways = []config.Way{{Name: "out", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}}
		proxy := ttHTTPProxy(1080, "out")
		proxy.Name = "alpha"
		conf.Proxies = []config.Proxy{proxy}
		conf.TUN.Enabled, conf.TUN.ForwardWay = true, "out"
		conf.TPROXY.Enabled, conf.TPROXY.ForwardWay = true, "out"
		conf.DNS.FakeIP.Enabled = true
		return conf
	}
	left, written := fingerprintsFor(test, fill(&config.Config{})), fingerprintsFor(test, fill(config.Default()))
	if len(left) != 3 || !maps.Equal(left, written) {
		test.Errorf("the fingerprints with the defaults written = %v, want those without %v", written, left)
	}
}
