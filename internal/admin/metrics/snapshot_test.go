package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/wzshiming/bridge"
)

func TestTransferStats(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule", Way: hops([]string{"socks5://hop:1080"})}})
	rule := registry.Rule("rule")
	inner, peer := net.Pipe()
	closeOnCleanup(t, peer)
	hopWrapped := rule.HopWrapper(Forward)(0, "socks5://hop:1080", bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		return inner, nil
	}))
	connected, err := wrapDialer(rule, hopWrapped).DialContext(context.Background(), "tcp", "target:443")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, connected)
	acceptedInner, client := net.Pipe()
	closeOnCleanup(t, client)
	accepted, err := rule.WrapListener(&pipeListener{connection: acceptedInner}).Accept()
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, accepted)
	setDeadlines(t, connected, peer, accepted, client)
	start := time.Now()
	registry.tick(start)
	transferBytes(t, client, accepted, 3)
	transferBytes(t, accepted, client, 5)
	transferBytes(t, connected, peer, 3)
	transferBytes(t, peer, connected, 5)
	registry.tick(start.Add(time.Second))
	counted := gather(t, registry).Rules[0]
	for name, stats := range map[string]Stats{"rule": counted.Stats, "url": counted.Forward[0].URLs[0].Stats, "target": counted.Targets[0].Stats} {
		if stats.Up != 3 || stats.Down != 5 || stats.RateUp != 3 || stats.RateDown != 5 || stats.PeakRateUp != 3 || stats.PeakRateDown != 5 {
			t.Errorf("%s = %+v, want 3 bytes up and 5 down, in one second", name, stats)
		}
		if stats.LastUp == "" || stats.LastDown == "" {
			t.Errorf("%s = %+v, want the times of the last transfers", name, stats)
		}
	}
	data, err := json.Marshal(registry.Connections("")[0])
	if err != nil {
		t.Fatal(err)
	}
	var connection map[string]interface{}
	if err := json.Unmarshal(data, &connection); err != nil {
		t.Fatal(err)
	}
	assertKeys(t, connection, "rule", "id", "network", "target", "via", "path", "started", "stats")
	stats := connection["stats"].(map[string]interface{})
	assertKeys(t, stats, append(statKeys, "last_active", "last_up", "last_down")...)
	for key, want := range map[string]float64{
		"up": 3, "down": 5, "rate_up": 3, "rate_down": 5, "peak_rate_up": 3, "peak_rate_down": 5,
	} {
		if stats[key] != want {
			t.Errorf("%s = %#v, want %v", key, stats[key], want)
		}
	}
	count := connected.(*conn).extra
	for key, timestamp := range map[string]int64{"last_active": count.lastActive.Load(), "last_up": count.lastUp.Load(), "last_down": count.lastDown.Load()} {
		if timestamp == 0 {
			t.Fatalf("%s was not recorded", key)
		}
		if want := time.Unix(0, timestamp).UTC().Format(time.RFC3339Nano); stats[key] != want {
			t.Errorf("%s = %#v, want %q", key, stats[key], want)
		}
	}
}

// statKeys are the keys of the JSON of Stats that are always there.
var statKeys = []string{"up", "down", "rate_up", "rate_down", "peak_rate_up", "peak_rate_down", "active", "total", "dials", "dial_failures", "latency_ms", "avg_latency_ms"}

func assertKeys(t *testing.T, object map[string]interface{}, expected ...string) {
	t.Helper()
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	expected = append([]string(nil), expected...)
	sort.Strings(expected)
	if !reflect.DeepEqual(keys, expected) {
		t.Fatalf("keys = %v, want %v", keys, expected)
	}
}

func TestConnections(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "first"}, {Name: "idle"}, {Name: "second"}})
	for index := range 8 {
		dialRulePipe(t, registry.Rule("first"), "example.com:443")
		dialRulePipe(t, registry.Rule("second"), "other:443")
		if index == 0 {
			if got := registry.Connections("")[0].ID; got != 1 {
				t.Fatalf("first ID = %d, want 1", got)
			}
		}
	}
	for range 10 {
		connections := registry.Connections("")
		seen := make(map[uint64]bool)
		var previous RuleConnection
		for index, connection := range connections {
			if index != 0 && connection.Rule == previous.Rule && connection.ID <= previous.ID || seen[connection.ID] {
				t.Fatalf("connections not sorted with registry-wide IDs: %+v", connections)
			}
			seen[connection.ID] = true
			previous = connection
		}
		if len(seen) != 16 || len(registry.Connections("first")) != 8 || len(registry.Connections("idle")) != 0 {
			t.Fatalf("connections assigned to wrong rules: %+v", connections)
		}
	}
	registry.Connections("")[0].Target = "changed"
	if registry.Connections("")[0].Target != "example.com:443" {
		t.Fatal("the listing shares live connection storage")
	}
	connection := registry.Connections("")[0].Connection
	for _, client := range []string{"", "127.0.0.1:12345"} {
		connection.Client = client
		data, err := json.Marshal(connection)
		if err != nil {
			t.Fatal(err)
		}
		var object map[string]interface{}
		if err := json.Unmarshal(data, &object); err != nil {
			t.Fatal(err)
		}
		keys := []string{"id", "network", "target", "via", "path", "started", "stats"}
		if client != "" {
			keys = append(keys, "client")
		}
		assertKeys(t, object, keys...)
		assertKeys(t, object["stats"].(map[string]interface{}), statKeys...)
		if path, ok := object["path"].([]interface{}); !ok || len(path) != 0 {
			t.Fatalf("direct path = %#v, want []", object["path"])
		}
	}
}

func TestTheTransportsOfATargetAreCountedApart(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	rule := registry.Rule("rule")
	for _, network := range []string{"tcp", "udp4", "tcp6"} {
		inner, peer := net.Pipe()
		closeOnCleanup(t, inner)
		closeOnCleanup(t, peer)
		connected, err := wrapDialer(rule, bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return inner, nil
		})).DialContext(context.Background(), network, "192.0.2.1:443")
		if err != nil {
			t.Fatal(err)
		}
		closeOnCleanup(t, connected)
	}
	snapshot := gather(t, registry).Rules[0]
	var targets []string
	for _, target := range snapshot.Targets {
		targets = append(targets, fmt.Sprintf("%s %s active %d", target.Network, target.Address, target.Stats.Active))
	}
	if want := []string{"tcp 192.0.2.1:443 active 2", "udp 192.0.2.1:443 active 1"}; !slices.Equal(targets, want) {
		t.Fatalf("targets = %q, want %q", targets, want)
	}
	var networks []string
	for _, connection := range snapshot.Connections {
		networks = append(networks, connection.Network)
	}
	if want := []string{"tcp", "udp", "tcp"}; !slices.Equal(networks, want) {
		t.Fatalf("connection networks = %q, want %q", networks, want)
	}
}
