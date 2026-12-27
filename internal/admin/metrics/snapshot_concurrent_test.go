package metrics

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bridge"
)

func TestStatsReusesFormattedTimes(t *testing.T) {
	count := newCounter(time.Now())
	first := time.Date(2026, 9, 15, 12, 0, 0, 123, time.UTC)
	count.dial(time.Millisecond, first, nil)
	want := first.Format(time.RFC3339Nano)
	if stats := count.stats(); stats.LastActive != want || stats.LastUp != "" || stats.LastDown != "" {
		t.Fatalf("stats = %+v, want last activity %q only", stats, want)
	}
	formatted := count.formatted.lastActive.Load()
	if stats := count.stats(); stats.LastActive != want || count.formatted.lastActive.Load() != formatted {
		t.Fatalf("unchanged activity formatted again: %q", stats.LastActive)
	}
	second := first.Add(time.Second)
	count.dial(time.Millisecond, second, nil)
	if stats := count.stats(); stats.LastActive != second.Format(time.RFC3339Nano) {
		t.Fatalf("later activity = %q, want %q", stats.LastActive, second.Format(time.RFC3339Nano))
	}
}

// A listing copies what it needs under the registry's lock and reads the rest after releasing it: a connection
// opens while one is still reading the counters.
func TestConnectionsReleaseTheRegistryBeforeReadingCounters(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	rule := registry.Rule("rule")
	dialer := wrapDialer(rule, bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		inner, peer := net.Pipe()
		closeOnCleanup(t, peer)
		return inner, nil
	}))
	connected, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.1:443")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, connected)
	// Reading the first connection waits for its counter.
	first := connected.(*conn).extra
	first.mu.Lock()
	listings := make(chan []RuleConnection, 1)
	go func() { listings <- registry.Connections("") }()
	time.Sleep(10 * time.Millisecond)
	dialed := make(chan error, 1)
	go func() {
		connected, err := dialer.DialContext(context.Background(), "tcp", "192.0.2.2:443")
		if err == nil {
			closeOnCleanup(t, connected)
		}
		dialed <- err
	}()
	select {
	case err := <-dialed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		first.mu.Unlock()
		t.Fatal("a dial waited for a listing reading the counters")
	}
	first.mu.Unlock()
	if connections := <-listings; len(connections) == 0 {
		t.Fatal("no connections listed, want the first")
	}
}

// Scrapes and listings read the hops, targets and connections that dials, reloads and ticks change at the same time.
func TestConcurrentChanges(t *testing.T) {
	registry := NewRegistry()
	way := func(index int) []Entry {
		return []Entry{{Name: "rule", Way: hops([]string{fmt.Sprintf("ssh://h%d:22", index)}, []string{fmt.Sprintf("ssh://h%d:22", index+1)})}}
	}
	registry.Sync(way(0))
	rule := registry.Rule("rule")
	base := bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		inner, peer := net.Pipe()
		peer.Close()
		return inner, nil
	})
	done := make(chan struct{})
	var group sync.WaitGroup
	group.Go(func() {
		for index := range 200 {
			registry.Sync(way(index))
			hop := rule.HopWrapper(Forward)(index%2, fmt.Sprintf("ssh://h%d:22", index+index%2), base)
			connected, err := wrapDialer(rule, hop).DialContext(context.Background(), "tcp", fmt.Sprintf("192.0.2.%d:443", index))
			if err != nil {
				t.Error(err)
				return
			}
			connected.Close()
		}
	})
	group.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			registry.tick(time.Now())
		}
	})
	for range 50 {
		gather(t, registry)
	}
	close(done)
	group.Wait()
	if rule := gather(t, registry).Rules[0]; len(rule.Forward) != 2 || len(rule.Targets) != 200 {
		t.Fatalf("hops = %+v and %d targets, want 2 and 200", rule.Forward, len(rule.Targets))
	}
}
