package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bridge"
)

func TestCollector(t *testing.T) {
	registry := collectorRegistry(t)
	collector := NewCollector(registry)
	if problems, err := testutil.CollectAndLint(collector); err != nil || len(problems) != 0 {
		t.Fatalf("lint = %v, %v", problems, err)
	}
	const expected = `# HELP bored_hop_bytes_total Total number of bytes transferred in each direction.
# TYPE bored_hop_bytes_total counter
bored_hop_bytes_total{direction="down",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 5
bored_hop_bytes_total{direction="up",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 3
# HELP bored_hop_info Proxy URL and parent hop for each configured hop.
# TYPE bored_hop_info gauge
bored_hop_info{hop="0",parent="local",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 1
# HELP bored_hop_last_transfer_timestamp_seconds Unix timestamp of the last byte transferred in each direction.
# TYPE bored_hop_last_transfer_timestamp_seconds gauge
bored_hop_last_transfer_timestamp_seconds{direction="down",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 100.75
bored_hop_last_transfer_timestamp_seconds{direction="up",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 100.25
# HELP bored_hop_peak_bandwidth_bytes_per_second Highest bytes per second observed in a completed sampling window since the last reset.
# TYPE bored_hop_peak_bandwidth_bytes_per_second gauge
bored_hop_peak_bandwidth_bytes_per_second{direction="down",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 5
bored_hop_peak_bandwidth_bytes_per_second{direction="up",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 3
# HELP bored_rule_active_connections Number of currently active connections.
# TYPE bored_rule_active_connections gauge
bored_rule_active_connections{rule="a"} 1
bored_rule_active_connections{rule="b"} 0
# HELP bored_rule_bytes_total Total number of bytes transferred in each direction.
# TYPE bored_rule_bytes_total counter
bored_rule_bytes_total{direction="down",rule="a"} 5
bored_rule_bytes_total{direction="up",rule="a"} 3
bored_rule_bytes_total{direction="down",rule="b"} 0
bored_rule_bytes_total{direction="up",rule="b"} 0
# HELP bored_rule_dial_duration_seconds Duration of successful dials in seconds.
# TYPE bored_rule_dial_duration_seconds summary
bored_rule_dial_duration_seconds_sum{rule="a"} 0.012345678
bored_rule_dial_duration_seconds_count{rule="a"} 1
bored_rule_dial_duration_seconds_sum{rule="b"} 0
bored_rule_dial_duration_seconds_count{rule="b"} 0
# HELP bored_rule_last_transfer_timestamp_seconds Unix timestamp of the last byte transferred in each direction.
# TYPE bored_rule_last_transfer_timestamp_seconds gauge
bored_rule_last_transfer_timestamp_seconds{direction="down",rule="a"} 100.75
bored_rule_last_transfer_timestamp_seconds{direction="up",rule="a"} 100.25
# HELP bored_rule_peak_bandwidth_bytes_per_second Highest bytes per second observed in a completed sampling window since the last reset.
# TYPE bored_rule_peak_bandwidth_bytes_per_second gauge
bored_rule_peak_bandwidth_bytes_per_second{direction="down",rule="a"} 5
bored_rule_peak_bandwidth_bytes_per_second{direction="up",rule="a"} 3
bored_rule_peak_bandwidth_bytes_per_second{direction="down",rule="b"} 0
bored_rule_peak_bandwidth_bytes_per_second{direction="up",rule="b"} 0
# HELP bored_target_dials_total Total number of dial attempts.
# TYPE bored_target_dials_total counter
bored_target_dials_total{network="tcp",rule="a",target="example.com:443",via=""} 1
bored_target_dials_total{network="tcp",rule="a",target="example.com:443",via="ssh://h:22"} 2
# HELP bored_target_last_transfer_timestamp_seconds Unix timestamp of the last byte transferred in each direction.
# TYPE bored_target_last_transfer_timestamp_seconds gauge
bored_target_last_transfer_timestamp_seconds{direction="down",network="tcp",rule="a",target="example.com:443",via="ssh://h:22"} 100.75
bored_target_last_transfer_timestamp_seconds{direction="up",network="tcp",rule="a",target="example.com:443",via="ssh://h:22"} 100.25
# HELP bored_target_peak_bandwidth_bytes_per_second Highest bytes per second observed in a completed sampling window since the last reset.
# TYPE bored_target_peak_bandwidth_bytes_per_second gauge
bored_target_peak_bandwidth_bytes_per_second{direction="down",network="tcp",rule="a",target="example.com:443",via=""} 0
bored_target_peak_bandwidth_bytes_per_second{direction="up",network="tcp",rule="a",target="example.com:443",via=""} 0
bored_target_peak_bandwidth_bytes_per_second{direction="down",network="tcp",rule="a",target="example.com:443",via="ssh://h:22"} 5
bored_target_peak_bandwidth_bytes_per_second{direction="up",network="tcp",rule="a",target="example.com:443",via="ssh://h:22"} 3
`
	if err := testutil.CollectAndCompare(collector, strings.NewReader(expected),
		"bored_rule_peak_bandwidth_bytes_per_second", "bored_rule_last_transfer_timestamp_seconds",
		"bored_hop_peak_bandwidth_bytes_per_second", "bored_hop_last_transfer_timestamp_seconds",
		"bored_target_peak_bandwidth_bytes_per_second", "bored_target_last_transfer_timestamp_seconds",
		"bored_rule_bytes_total", "bored_hop_bytes_total", "bored_hop_info",
		"bored_target_dials_total", "bored_rule_active_connections", "bored_rule_dial_duration_seconds"); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorTransferStats(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule", Way: hops([]string{"socks5://hop:1080"})}})
	rule := registry.Rule("rule")
	counts := []*counter{
		rule.count,
		rule.HopWrapper(Forward)(0, "socks5://hop:1080", &net.Dialer{}).(*hopDialer).counter(),
		rule.target(targetKey{address: "target:443"}),
	}
	start := time.Unix(100, 0)
	registry.tick(start)
	for _, count := range counts {
		count.addBytes(true, 100, start.Add(250*time.Millisecond).UnixNano())
	}
	registry.tick(start.Add(time.Second))
	for _, count := range counts {
		count.addBytes(true, 20, start.Add(1250*time.Millisecond).UnixNano())
	}
	registry.tick(start.Add(2 * time.Second))
	registry.tick(start.Add(3 * time.Second))
	collector := NewCollector(registry)
	if problems, err := testutil.CollectAndLint(collector); err != nil || len(problems) != 0 {
		t.Fatalf("lint = %v, %v", problems, err)
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(collector)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	wanted := make(map[string]bool)
	for _, level := range []string{"rule", "hop", "target"} {
		wanted["bored_"+level+"_peak_bandwidth_bytes_per_second"] = false
		wanted["bored_"+level+"_last_transfer_timestamp_seconds"] = false
	}
	for _, family := range families {
		name := family.GetName()
		if _, exists := wanted[name]; !exists {
			continue
		}
		wanted[name] = true
		peak := strings.HasSuffix(name, "peak_bandwidth_bytes_per_second")
		wantSamples := 1
		if peak {
			wantSamples = 2
		}
		if family.GetType().String() != "GAUGE" || len(family.Metric) != wantSamples {
			t.Fatalf("%s = %v, want %d gauges", name, family, wantSamples)
		}
		for _, metric := range family.Metric {
			var direction string
			for _, label := range metric.Label {
				if label.GetName() == "direction" {
					direction = label.GetValue()
				}
			}
			if direction != "up" && direction != "down" {
				t.Fatalf("%s has no valid direction: %v", name, metric)
			}
			want := 101.25
			if peak {
				want = 100
				if direction == "down" {
					want = 0
				}
			} else if direction != "up" {
				t.Fatalf("%s emitted an untouched direction: %v", name, metric)
			}
			if got := metric.GetGauge().GetValue(); got != want {
				t.Errorf("%s direction %s = %g, want %g", name, direction, got, want)
			}
		}
	}
	for name, found := range wanted {
		if !found {
			t.Errorf("missing metric family %s", name)
		}
	}
}

func TestCollectorHandler(t *testing.T) {
	registry := collectorRegistry(t)
	handler := NewHandler(registry)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	if contentType := response.Header().Get("Content-Type"); !strings.HasPrefix(contentType, "text/plain") {
		t.Fatalf("Content-Type = %q", contentType)
	}
	body := response.Body.String()
	for _, text := range []string{"bored_rule_bytes_total{", "go_goroutines", "ssh://u:xxxxx@h:22"} {
		if !strings.Contains(body, text) {
			t.Errorf("response does not contain %q", text)
		}
	}
	if strings.Contains(body, "secret") {
		t.Fatal("response leaked a proxy password")
	}
	t.Run("process", func(t *testing.T) {
		switch runtime.GOOS {
		case "darwin", "windows":
		case "js", "wasip1", "ios":
			t.Skip("process collector is unsupported on this platform")
		default:
			if _, err := os.Stat("/proc"); err != nil {
				t.Skip("process collector requires procfs on this platform")
			}
		}
		if !strings.Contains(body, "process_") {
			t.Fatal("response has no process metrics")
		}
	})
	empty := httptest.NewRecorder()
	NewHandler(NewRegistry()).ServeHTTP(empty, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if empty.Code != http.StatusOK || strings.Contains(empty.Body.String(), "bored_rule_bytes_total{") {
		t.Fatalf("independent handler = %d: %s", empty.Code, empty.Body.String())
	}
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if strings.HasPrefix(family.GetName(), "bored_") {
			t.Fatalf("collector registered globally: %s", family.GetName())
		}
	}
}

// TestCollectorHandlerByName asks for some metrics by name, which are what a whole scrape has of them, and collects no
// level that none of them is of.
func TestCollectorHandlerByName(t *testing.T) {
	registry := collectorRegistry(t)
	handler := NewHandler(registry, NewStateCollector(State{
		Rules:  func() []entry.Rule { return []entry.Rule{{Name: "a"}} },
		Reload: func() (bool, time.Time) { return false, time.Time{} },
	}))
	scrape := func(names ...string) []string {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics?"+url.Values{"name[]": names}.Encode(), nil))
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", response.Code, response.Body.String())
		}
		var lines []string
		for line := range strings.Lines(response.Body.String()) {
			if !strings.HasPrefix(line, "#") {
				lines = append(lines, line)
			}
		}
		return lines
	}
	whole := scrape()
	for _, names := range [][]string{
		{"bored_rule_bytes_total"}, {"bored_rule_info", "bored_rule_connections_total", "bored_stats_reset_timestamp_seconds"},
		{"bored_hop_bytes_total"}, {"bored_hop_info"}, {"bored_target_bytes_total"}, {"bored_route_connections_total", "bored_hop_dials_total"},
	} {
		var want []string
		for _, line := range whole {
			if slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(line, name+"{") || strings.HasPrefix(line, name+" ") }) {
				want = append(want, line)
			}
		}
		if got := scrape(names...); !slices.Equal(got, want) {
			t.Errorf("%v: got %q, want %q", names, got, want)
		}
	}

	metrics := make(chan prometheus.Metric, 1000)
	(&collector{registry: registry, wanted: func(prefix string) bool { return prefix == "bored_hop_" }}).Collect(metrics)
	close(metrics)
	for metric := range metrics {
		if desc := metric.Desc().String(); strings.Contains(desc, `"bored_target_`) || strings.Contains(desc, `"bored_route_`) {
			t.Errorf("collected %s, which was not asked for", desc)
		}
	}
}

// TestCollectorHandlerWithATargetThatIsNotText has a client ask for a name of any bytes, which the scrape tells as text.
func TestCollectorHandlerWithATargetThatIsNotText(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "a"}})
	rule := registry.Rule("a")
	dialer := wrapDialer(rule, bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }))
	if _, err := dialer.DialContext(t.Context(), "tcp", "\xff:80"); err == nil {
		t.Fatal("dial succeeded")
	}
	conn := rule.WrapPacketConn(t.Context(), &ttPacketConn{reads: make(chan ttPacket)})
	if _, err := conn.WriteTo([]byte("x"), &net.UnixAddr{Name: "\xfe:53", Net: "udp"}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	NewHandler(registry).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	for _, target := range []string{"\ufffd:80", "\ufffd:53"} {
		if !strings.Contains(response.Body.String(), `target="`+target+`"`) {
			t.Errorf("the metrics tell of no target %q", target)
		}
	}
}

func TestCollectorGather(t *testing.T) {
	reg := prometheus.NewRegistry()
	if err := reg.Register(NewCollector(collectorRegistry(t))); err != nil {
		t.Fatal(err)
	}
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(families) != 36 {
		t.Fatalf("metric families = %d, want 36", len(families))
	}
	type sample struct {
		labels                                   map[string]string
		up, down, total, active, dials, failures float64
		duration, activity                       float64
	}
	expected := map[string][]sample{
		"rule": {
			{labels: map[string]string{"rule": "a"}, up: 3, down: 5, total: 1, active: 1, dials: 3, failures: 2, duration: 0.012345678, activity: 100},
			{labels: map[string]string{"rule": "b"}},
		},
		"hop": {
			{labels: map[string]string{"rule": "a", "way": "forward", "hop": "0", "url": "ssh://u:xxxxx@h:22"}, up: 3, down: 5, total: 1, active: 1, dials: 2, failures: 1, duration: 0.012345678, activity: 100},
		},
		"target": {
			{labels: map[string]string{"rule": "a", "network": "tcp", "target": "example.com:443", "via": "ssh://h:22"}, up: 3, down: 5, total: 1, active: 1, dials: 2, failures: 1, duration: 0.012345678, activity: 100},
			{labels: map[string]string{"rule": "a", "network": "tcp", "target": "example.com:443", "via": ""}, dials: 1, failures: 1, activity: 100},
		},
	}
	checked := 0
	for _, family := range families {
		level, suffix, _ := strings.Cut(strings.TrimPrefix(family.GetName(), "bored_"), "_")
		for _, metric := range family.Metric {
			checked++
			labels := make(map[string]string)
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if family.GetName() == "bored_hop_info" {
				if family.GetType().String() != "GAUGE" || metric.GetGauge().GetValue() != 1 || labels["parent"] != "local" {
					t.Fatalf("hop info = %v", metric)
				}
				continue
			}
			if family.GetName() == "bored_stats_reset_timestamp_seconds" {
				if family.GetType().String() != "GAUGE" || len(labels) != 0 || metric.GetGauge().GetValue() != 100 {
					t.Fatalf("reset timestamp = %v", metric)
				}
				continue
			}
			direction := labels["direction"]
			delete(labels, "direction")
			var want *sample
			for _, candidate := range expected[level] {
				if reflect.DeepEqual(labels, candidate.labels) {
					want = &candidate
					break
				}
			}
			if want == nil {
				t.Fatalf("unexpected labels for %s: %v", family.GetName(), labels)
			}
			kind, value := "GAUGE", float64(0)
			switch suffix {
			case "bytes_total", "bandwidth_bytes_per_second", "peak_bandwidth_bytes_per_second", "last_transfer_timestamp_seconds":
				if direction == "up" {
					value = want.up
				} else if direction == "down" {
					value = want.down
				} else {
					t.Fatalf("unexpected direction %q", direction)
				}
				if suffix == "bytes_total" {
					kind = "COUNTER"
				}
				if suffix == "last_transfer_timestamp_seconds" {
					if value == 0 {
						t.Fatal("last transfer emitted for an untouched direction")
					}
					value = 100.25
					if direction == "down" {
						value = 100.75
					}
				}
			case "connections_total":
				kind, value = "COUNTER", want.total
			case "active_connections":
				value = want.active
			case "dials_total":
				kind, value = "COUNTER", want.dials
			case "dial_failures_total":
				kind, value = "COUNTER", want.failures
			case "dial_duration_seconds":
				kind, value = "SUMMARY", want.duration
				if summary := metric.GetSummary(); summary.GetSampleCount() != uint64(want.dials-want.failures) || len(summary.Quantile) != 0 {
					t.Fatalf("summary = %v", summary)
				}
			case "last_dial_duration_seconds":
				if want.dials == want.failures {
					t.Fatal("last dial duration emitted without a successful dial")
				}
				value = want.duration
			case "last_activity_timestamp_seconds":
				if want.activity == 0 {
					t.Fatal("last activity emitted for an idle counter")
				}
				value = want.activity
			case "targets_evicted_total":
				kind = "COUNTER"
			default:
				t.Fatalf("unexpected metric family %s", family.GetName())
			}
			if suffix != "bytes_total" && suffix != "bandwidth_bytes_per_second" && suffix != "peak_bandwidth_bytes_per_second" && suffix != "last_transfer_timestamp_seconds" && direction != "" {
				t.Fatalf("unexpected direction label on %s", family.GetName())
			}
			got := metric.GetGauge().GetValue() + metric.GetCounter().GetValue() + metric.GetSummary().GetSampleSum()
			if family.GetType().String() != kind || got != value {
				t.Errorf("%s %v = %s %g, want %s %g", family.GetName(), labels, family.GetType(), got, kind, value)
			}
		}
	}
	if checked != 72 {
		t.Fatalf("metrics = %d, want 72", checked)
	}
}

func TestCollectorRemovesSeries(t *testing.T) {
	registry := collectorRegistry(t)
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewCollector(registry))
	if _, err := reg.Gather(); err != nil {
		t.Fatal(err)
	}
	if err := registry.Disconnect(registry.Connections("")[0].ID); err != nil {
		t.Fatal(err)
	}
	registry.Sync([]Entry{{Name: "a"}, {Name: "b"}})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if strings.HasPrefix(family.GetName(), "bored_hop_") {
			t.Errorf("removed hop retained: %s", family.GetName())
		}
	}
	registry.Sync([]Entry{{Name: "b"}})
	families, err = reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				if label.GetName() == "rule" && label.GetValue() == "a" {
					t.Errorf("removed rule retained in %s", family.GetName())
				}
			}
		}
	}
}

func TestCollectorHopParents(t *testing.T) {
	registry := NewRegistry()
	way := hops([]string{"ssh://hop0:22"}, []string{"ssh://hop1:22"})
	registry.Sync([]Entry{{Name: "a", Listen: way, Way: way}})
	const expected = `# HELP bored_hop_info Proxy URL and parent hop for each configured hop.
# TYPE bored_hop_info gauge
bored_hop_info{hop="0",parent="1",rule="a",url="ssh://hop0:22",way="forward"} 1
bored_hop_info{hop="0",parent="1",rule="a",url="ssh://hop0:22",way="listen"} 1
bored_hop_info{hop="1",parent="local",rule="a",url="ssh://hop1:22",way="forward"} 1
bored_hop_info{hop="1",parent="local",rule="a",url="ssh://hop1:22",way="listen"} 1
`
	if err := testutil.CollectAndCompare(NewCollector(registry), strings.NewReader(expected), "bored_hop_info"); err != nil {
		t.Fatal(err)
	}
}

// The hops of a route that starts from this machine again have no parent there, and those after a way have its first hop.
func TestCollectorHopParentsOfRoutes(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "a", Way: []Node{
		{URLs: []string{"ssh://main:22"}, Parent: -1},
		{URLs: []string{"ssh://other:22"}, Parent: -1},
		{URLs: []string{"ssh://after:22"}, Parent: 0},
	}}})
	const expected = `# HELP bored_hop_info Proxy URL and parent hop for each configured hop.
# TYPE bored_hop_info gauge
bored_hop_info{hop="0",parent="local",rule="a",url="ssh://main:22",way="forward"} 1
bored_hop_info{hop="1",parent="local",rule="a",url="ssh://other:22",way="forward"} 1
bored_hop_info{hop="2",parent="0",rule="a",url="ssh://after:22",way="forward"} 1
`
	if err := testutil.CollectAndCompare(NewCollector(registry), strings.NewReader(expected), "bored_hop_info"); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorDuplicateURLs(t *testing.T) {
	registry := collectorRegistry(t)
	registry.Sync([]Entry{
		{Name: "a", Way: hops([]string{
			"ssh://u:secret@h:22", "ssh://u:secret@h:22", "ssh://u:other@h:22",
		})},
		{Name: "b"},
	})
	const expected = `# HELP bored_hop_bytes_total Total number of bytes transferred in each direction.
# TYPE bored_hop_bytes_total counter
bored_hop_bytes_total{direction="down",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 5
bored_hop_bytes_total{direction="up",hop="0",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 3
# HELP bored_hop_info Proxy URL and parent hop for each configured hop.
# TYPE bored_hop_info gauge
bored_hop_info{hop="0",parent="local",rule="a",url="ssh://u:xxxxx@h:22",way="forward"} 1
`
	if err := testutil.CollectAndCompare(NewCollector(registry), strings.NewReader(expected), "bored_hop_bytes_total", "bored_hop_info"); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorConcurrentScrapes(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "a", Way: hops([]string{"ssh://u:secret@h:22"})}})
	rule := registry.Rule("a")
	inner, peer := net.Pipe()
	closeOnCleanup(t, inner)
	closeOnCleanup(t, peer)
	connected, err := wrapDialer(rule, rule.HopWrapper(Forward)(0, "ssh://u:secret@h:22",
		bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return inner, nil
		}))).DialContext(context.Background(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, connected)
	accepted, err := rule.WrapListener(&pipeListener{connection: peer}).Accept()
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, accepted)
	setDeadlines(t, connected, accepted)
	failing := wrapDialer(rule, rule.HopWrapper(Forward)(0, "ssh://u:secret@h:22",
		bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		})))
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewCollector(registry))
	start := make(chan struct{})
	trafficDone := make(chan struct{})
	ticksDone := make(chan struct{})
	var group sync.WaitGroup
	var writes, scrapes, ticks atomic.Int64
	group.Go(func() {
		<-start
		if _, err := io.Copy(io.Discard, accepted); err != nil {
			t.Error(err)
		}
	})
	group.Go(func() {
		defer close(trafficDone)
		defer connected.Close()
		<-start
		for range 200 {
			if _, err := connected.Write([]byte("traffic")); err != nil {
				t.Error(err)
				return
			}
			writes.Add(1)
			if connection, err := failing.DialContext(context.Background(), "tcp", "example.com:443"); connection != nil || !errors.Is(err, net.ErrClosed) {
				t.Errorf("failed dial = (%v, %v)", connection, err)
				return
			}
		}
	})
	group.Go(func() {
		defer close(ticksDone)
		<-start
		for {
			registry.tick(time.Now().Add(time.Second))
			ticks.Add(1)
			select {
			case <-trafficDone:
				return
			default:
			}
		}
	})
	for range 2 {
		group.Go(func() {
			<-start
			for {
				families, err := reg.Gather()
				if err != nil {
					t.Error(err)
					return
				}
				for _, family := range families {
					for _, metric := range family.Metric {
						if strings.HasSuffix(family.GetName(), "active_connections") && metric.GetGauge().GetValue() < 0 {
							t.Errorf("negative active connections: %v", metric)
						}
						if strings.HasSuffix(family.GetName(), "dial_duration_seconds") && metric.GetSummary().GetSampleCount() > 1 {
							t.Errorf("incoherent successful dial count: %v", metric)
						}
					}
				}
				scrapes.Add(1)
				select {
				case <-ticksDone:
					return
				default:
				}
			}
		})
	}
	close(start)
	group.Wait()
	if writes.Load() != 200 || scrapes.Load() == 0 || ticks.Load() == 0 {
		t.Fatalf("writes = %d, scrapes = %d, ticks = %d", writes.Load(), scrapes.Load(), ticks.Load())
	}
}
