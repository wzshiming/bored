package metrics

import (
	"context"
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bridge"
)

func TestRegistrySync(t *testing.T) {
	registry := NewRegistry()
	if registry.Rule("unknown") != nil {
		t.Fatal("unknown rule should be nil")
	}
	const kept = "ssh://user:secret@exit:22"
	const removed = "socks5://removed:1080"
	const entry = "socks5://entry:1080"
	rules := []Entry{
		{Name: "first", Listen: hops([]string{kept}), Way: hops(
			[]string{removed, kept},
			[]string{"socks5://middle:1080"},
			[]string{entry},
		)},
		{Name: "second"},
	}
	registry.Sync(rules)
	first := registry.Rule("first")
	first.count.total.Store(7)
	first.count.up.Store(50)
	forward := first.HopWrapper(Forward)(0, kept, &net.Dialer{}).(*hopDialer).counter()
	forward.total.Store(3)
	forward.up.Store(12)
	listening := first.HopWrapper(Listen)(0, kept, &net.Dialer{}).(*hopDialer).counter()
	listening.up.Store(4)
	initial := gather(t, registry)
	if len(initial.Rules) != 2 || initial.Rules[0].Name != "first" || initial.Rules[1].Name != "second" {
		t.Fatalf("rules = %+v, want first and second", initial.Rules)
	}
	for index, parent := range []int{1, 2, -1} {
		hop := initial.Rules[0].Forward[index]
		if hop.Index != index || hop.ParentIndex != parent {
			t.Fatalf("hop %d = %+v, want parent %d", index, hop, parent)
		}
	}
	if got := initial.Rules[0].Forward[0].URLs; len(got) != 2 || got[0].URL != removed || got[1].URL != "ssh://user:xxxxx@exit:22" {
		t.Fatalf("URLs/redaction = %+v", got)
	}
	if initial.Rules[0].Listen[0].URLs[0].Stats.Up != 4 || initial.Rules[0].Forward[0].URLs[1].Stats.Up != 12 {
		t.Fatal("listen and forward counters were mixed")
	}
	rules[0].Way = hops(
		[]string{"ssh://user:new-password@exit:22", "socks5://new:1080"},
		[]string{entry},
	)
	registry.Sync([]Entry{rules[1], rules[0]})
	if registry.Rule("first") != first {
		t.Fatal("rule pointer was not retained")
	}
	updated := gather(t, registry)
	if !slices.Equal(registry.order, []string{"second", "first"}) {
		t.Fatal("reload did not update rule order")
	}
	stats := updated.Rules[0]
	if stats.Stats.Total != 7 || stats.Stats.Up != 50 {
		t.Fatal("rule counters were lost")
	}
	if len(stats.Forward) != 2 || len(stats.Forward[0].URLs) != 2 || stats.Forward[0].URLs[1].Stats.Total != 3 {
		t.Fatalf("matching URL was not retained: %+v", stats.Forward)
	}
	if stats.Forward[0].URLs[0].Stats != (Stats{}) || stats.Forward[1].URLs[0].Stats != (Stats{}) {
		t.Fatal("new or moved URL inherited counters")
	}
	rules[0].Name = "renamed"
	registry.Sync([]Entry{rules[0]})
	if registry.Rule("first") != nil || registry.Rule("second") != nil {
		t.Fatal("removed rules remain in registry")
	}
	if got := gather(t, registry).Rules[0]; got.Name != "renamed" || got.Stats != (Stats{}) {
		t.Fatalf("renamed rule inherited counters: %+v", got)
	}
}

// Counters created late in a window must not extrapolate their first rate (and peak) from a partial window.
func TestRegistryCountersMeasureFromLastTick(t *testing.T) {
	const url = "ssh://u:secret@first:22"
	registry := NewRegistry()
	start := time.Unix(100, 0)
	registry.tick(start)
	registry.Sync([]Entry{{Name: "rule", Way: hops([]string{url})}})
	rule := registry.Rule("rule")
	registry.mu.Lock()
	target := rule.target(targetKey{address: "example.com:443"})
	registry.mu.Unlock()
	hop := rule.HopWrapper(Forward)(0, url, &net.Dialer{}).(*hopDialer).counter()
	counters := map[string]*counter{"rule": rule.count, "target": target, "hop": hop}
	stats := func() map[string]Stats {
		snapshot := gather(t, registry).Rules[0]
		return map[string]Stats{"rule": snapshot.Stats, "target": snapshot.Targets[0].Stats, "hop": snapshot.Forward[0].URLs[0].Stats}
	}
	for _, count := range counters {
		count.addBytes(true, 100, start.Add(900*time.Millisecond).UnixNano())
	}
	registry.tick(start.Add(time.Second))
	for name, current := range stats() {
		if current.RateUp != 100 || current.PeakRateUp != 100 {
			t.Fatalf("%s after creation: rate/peak = (%d, %d), want (100, 100)", name, current.RateUp, current.PeakRateUp)
		}
	}
}

func TestRegistryHopURLs(t *testing.T) {
	for role, wayName := range []string{"listen", "forward"} {
		for _, test := range []struct {
			name      string
			secondURL string
		}{
			{name: "different URLs", secondURL: "ssh://u:secret@second:22"},
			{name: "duplicate redacted URLs", secondURL: "ssh://u:other@first:22"},
		} {
			t.Run(wayName+"/"+test.name, func(t *testing.T) {
				const firstURL = "ssh://u:secret@first:22"
				way := hops([]string{firstURL, test.secondURL})
				rules := []Entry{{Name: "rule"}}
				if Role(role) == Listen {
					rules[0].Listen = way
				} else {
					rules[0].Way = way
				}
				registry := NewRegistry()
				registry.Sync(rules)
				rule := registry.Rule("rule")
				first := rule.HopWrapper(Role(role))(0, firstURL, &net.Dialer{}).(*hopDialer).counter()
				second := rule.HopWrapper(Role(role))(0, test.secondURL, &net.Dialer{}).(*hopDialer).counter()
				start := time.Unix(100, 0)
				registry.tick(start)
				first.addBytes(true, 100, start.Add(100*time.Millisecond).UnixNano())
				first.addBytes(false, 80, start.Add(900*time.Millisecond).UnixNano())
				registry.tick(start.Add(time.Second))
				if first != second {
					second.addBytes(true, 100, start.Add(1800*time.Millisecond).UnixNano())
					second.addBytes(false, 80, start.Add(1200*time.Millisecond).UnixNano())
				}
				registry.tick(start.Add(2 * time.Second))
				getURLs := func() []urlStatistics {
					snapshot := gather(t, registry).Rules[0]
					if Role(role) == Listen {
						return snapshot.Listen[0].URLs
					}
					return snapshot.Forward[0].URLs
				}
				assertPeaks := func() {
					t.Helper()
					for _, url := range getURLs() {
						if url.Stats.PeakRateUp != 100 || url.Stats.PeakRateDown != 80 {
							t.Fatalf("URL peaks = %+v, want (100, 80)", url)
						}
					}
				}
				assertPeaks()
				registry.tick(start.Add(3 * time.Second))
				assertPeaks()
				for _, url := range getURLs() {
					if url.Stats.RateUp != 0 || url.Stats.RateDown != 0 {
						t.Fatalf("idle URL rates = %+v", url)
					}
				}
				registry.Sync(rules)
				assertPeaks()
				way[0].URLs = []string{firstURL, "ssh://replacement:22"}
				registry.Sync(rules)
				if urls := getURLs(); urls[1].Stats.PeakRateUp != 100 || urls[0].Stats != (Stats{}) {
					t.Fatal("sync failed to retain matching URL counters or clear replacement counters")
				}
			})
		}
	}
}

func TestRegistryDisconnect(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	connected, peer := dialRulePipe(t, registry.Rule("rule"), "example.com:443")
	id := registry.Connections("")[0].ID
	done := make(chan error, 1)
	go func() { done <- registry.Disconnect(id) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Disconnect blocked while closing the connection")
	}
	if size, err := peer.Read(make([]byte, 1)); size != 0 || err != io.EOF {
		t.Fatalf("peer Read = (%d, %v), want EOF", size, err)
	}
	if err := connected.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot := gather(t, registry).Rules[0]
	if len(snapshot.Connections) != 0 || snapshot.Targets[0].Stats.Active != 0 || snapshot.Targets[0].Stats.Total != 1 {
		t.Fatalf("after Disconnect = %+v", snapshot)
	}
	for _, unknown := range []uint64{0, id, 42} {
		if err := registry.Disconnect(unknown); err == nil || err.Error() != fmt.Sprintf("connection %d not found", unknown) {
			t.Fatalf("Disconnect(%d) = %v, want not found", unknown, err)
		}
	}
	inner := &ttPacketConn{reads: make(chan ttPacket)}
	packet := registry.Rule("rule").WrapPacketConn(context.Background(), inner)
	if _, err := packet.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}); err != nil {
		t.Fatal(err)
	}
	if connections := registry.Connections(""); len(connections) != 1 {
		t.Fatalf("connections = %+v, want the packet conn", connections)
	} else if err := registry.Disconnect(connections[0].ID); err != nil || !inner.closed {
		t.Fatalf("Disconnect = %v, inner closed = %v; want nil and closed", err, inner.closed)
	}
	if connections := registry.Connections(""); len(connections) != 0 {
		t.Fatalf("connections after Disconnect = %+v, want none", connections)
	}
}

func TestRegistrySyncDropsConnections(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "removed"}, {Name: "kept"}})
	removed, peer := dialRulePipe(t, registry.Rule("removed"), "example.com:443")
	dialRulePipe(t, registry.Rule("kept"), "example.com:443")
	before := registry.Connections("kept")
	id := registry.Connections("removed")[0].ID
	registry.Sync([]Entry{{Name: "kept"}})
	if connections := registry.Connections(""); len(connections) != 1 || !reflect.DeepEqual(connections, before) {
		t.Fatalf("reload connections = %+v, want only retained rule", connections)
	}
	if err := registry.Disconnect(id); err == nil || err.Error() != fmt.Sprintf("connection %d not found", id) {
		t.Fatalf("removed rule Disconnect = %v, want not found", err)
	}
	transferBytes(t, removed, peer, 3)
	transferBytes(t, peer, removed, 5)
	registry.Sync([]Entry{{Name: "removed"}, {Name: "kept"}})
	dialRulePipe(t, registry.Rule("removed"), "example.com:443")
	if connections := registry.Connections("removed"); len(connections) != 1 || connections[0].ID <= before[0].ID {
		t.Fatalf("re-added rule connections = %+v, want a new ID", connections)
	}
	if err := removed.Close(); err != nil {
		t.Fatal(err)
	}
	if len(registry.Connections("removed")) != 1 {
		t.Fatal("closing a removed connection deleted the new rule's connection")
	}
}

func TestRegistrySyncDuringDial(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	rule := registry.Rule("rule")
	inner, peer := net.Pipe()
	closeOnCleanup(t, inner)
	closeOnCleanup(t, peer)
	started := make(chan struct{})
	resume := make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(resume) }) })
	dialer := wrapDialer(rule, bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		close(started)
		<-resume
		return inner, nil
	}))
	done := make(chan net.Conn, 1)
	go func() {
		connected, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
		if err != nil {
			t.Error(err)
		}
		done <- connected
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	registry.Sync(nil)
	registry.Sync([]Entry{{Name: "rule"}})
	release.Do(func() { close(resume) })
	var connected net.Conn
	select {
	case connected = <-done:
	case <-time.After(time.Second):
		t.Fatal("dial did not finish")
	}
	if connected == nil {
		t.Fatal("dial returned no connection")
	}
	closeOnCleanup(t, connected)
	setDeadlines(t, connected, peer)
	transferBytes(t, connected, peer, 3)
	registry.mu.RLock()
	count := len(registry.live)
	registry.mu.RUnlock()
	if count != 0 || len(registry.Connections("")) != 0 {
		t.Fatal("completed dial re-registered a removed rule")
	}
}

func TestRegistryConcurrentConnections(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	dialer := wrapDialer(registry.Rule("rule"), bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		inner, peer := net.Pipe()
		peer.Close()
		return inner, nil
	}))
	start := make(chan struct{})
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			<-start
			for range 50 {
				connected, err := dialer.DialContext(context.Background(), "tcp", "example.com:443")
				if err != nil {
					t.Error(err)
					return
				}
				for _, connection := range registry.Connections("") {
					if err := registry.Disconnect(connection.ID); err != nil && err.Error() != fmt.Sprintf("connection %d not found", connection.ID) {
						t.Error(err)
					}
				}
				if err := connected.Close(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	workers.Go(func() {
		<-start
		for range 100 {
			registry.tick(time.Now())
			gather(t, registry)
			registry.Sync([]Entry{{Name: "rule"}})
		}
	})
	close(start)
	done := make(chan struct{})
	go func() {
		workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent connection operations did not finish")
	}
	if connections := registry.Connections(""); len(connections) != 0 {
		t.Fatalf("connections leaked after concurrent closes: %+v", connections)
	}
}

// The hops of the routes follow those of the way, and those of a way a route names start from this machine again.
func TestRegistrySyncListsTheHopsOfTheRoutes(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule", Way: []Node{
		{URLs: []string{"socks5://exit:1080"}, Parent: 1},
		{URLs: []string{"socks5://gate:1080"}, Parent: -1},
		{URLs: []string{"socks5://after:1080"}, Parent: 0},
		{URLs: []string{"socks5://far:1080"}, Parent: 4},
		{URLs: []string{"socks5://near:1080"}, Parent: -1},
		{URLs: []string{"socks5://last:1080"}, Parent: 3},
	}}})
	hops := gather(t, registry).Rules[0].Forward
	want := []struct {
		url    string
		parent int
	}{
		{"socks5://exit:1080", 1},
		{"socks5://gate:1080", -1},
		{"socks5://after:1080", 0},
		{"socks5://far:1080", 4},
		{"socks5://near:1080", -1},
		{"socks5://last:1080", 3},
	}
	if len(hops) != len(want) {
		t.Fatalf("hops = %+v, want %d", hops, len(want))
	}
	for index, want := range want {
		if hop := hops[index]; hop.Index != index || hop.ParentIndex != want.parent || len(hop.URLs) != 1 || hop.URLs[0].URL != want.url {
			t.Errorf("hop %d = %+v, want %s with parent %d", index, hop, want.url, want.parent)
		}
	}
}

func TestRunCanceled(t *testing.T) {
	registry := NewRegistry()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		registry.Run(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

// TestRegistryReset has the statistics start anew, the open connections go on, and the targets without any be forgotten.
func TestRegistryReset(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	rule := registry.Rule("rule")
	// The rule counts the connections of its clients, a target those dialed to it.
	inner, clientPeer := net.Pipe()
	closeOnCleanup(t, clientPeer)
	client, err := rule.WrapListener(&pipeListener{connection: inner}).Accept()
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, client)
	connected, peer := dialRulePipe(t, rule, "example.com:443")
	start := time.Now()
	registry.tick(start)
	transferBytes(t, connected, peer, 3)
	transferBytes(t, peer, connected, 5)
	registry.tick(start.Add(time.Second))
	before := registry.Connections("")[0]
	other, _ := dialRulePipe(t, rule, "other.example.com:443")
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	registry.mu.Lock()
	rule.targetsEvicted, registry.since = 3, time.Unix(1, 0)
	registry.mu.Unlock()
	resetAt := time.Now()
	registry.Reset()
	if rule.targetsEvicted != 0 {
		t.Errorf("%d targets evicted, want none since the reset", rule.targetsEvicted)
	}
	if registry.since.Before(resetAt) {
		t.Errorf("since = %v, want the reset at %v", registry.since, resetAt)
	}
	open := Stats{Active: 1}
	snapshot := gather(t, registry).Rules[0]
	if snapshot.Stats != open {
		t.Errorf("reset = %+v, want the open connection of the client alone", snapshot)
	}
	if len(snapshot.Targets) != 1 || snapshot.Targets[0].Address != "example.com:443" || snapshot.Targets[0].Stats != open {
		t.Errorf("targets = %+v, want that of the open connection alone", snapshot.Targets)
	}
	connections := registry.Connections("")
	if len(connections) != 1 || connections[0].ID != before.ID || connections[0].Stats != (Stats{}) {
		t.Fatalf("connections = %+v, want %+v without traffic", connections, before)
	}
	if started, err := time.Parse(time.RFC3339Nano, connections[0].Started); err != nil || started.Before(resetAt) {
		t.Errorf("started = %v, %v, want at the reset %v", started, err, resetAt)
	}

	transferBytes(t, connected, peer, 7)
	registry.tick(start.Add(2 * time.Second))
	stats := gather(t, registry).Rules[0].Targets[0].Stats
	if stats.Up != 7 || stats.Down != 0 || stats.RateUp != 7 || stats.Total != 0 {
		t.Errorf("stats = %+v, want the traffic since the reset", stats)
	}
	if err := connected.Close(); err != nil {
		t.Fatal(err)
	}
	if got := gather(t, registry).Rules[0].Targets[0].Stats.Active; got != 0 {
		t.Errorf("active = %d once the connection is closed, want none", got)
	}
}
