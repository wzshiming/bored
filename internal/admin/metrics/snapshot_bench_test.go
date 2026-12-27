package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/wzshiming/bridge"
)

// These benchmarks use only the exported API, so that CI runs them on the base of a pull request as well, to compare.

// benchLive is how many of a benchmark rule's targets keep a connection open.
const benchLive = 100

// benchRule is a registry whose rule has MaxTargets targets, each with one connection that transferred a few bytes
// each way, as a rule has after a while of browsing; benchLive of the connections stay open.
func benchRule(b *testing.B) *Registry {
	b.Helper()
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	dialer := registry.Rule("rule").Of(Entry{}).WrapDialer(bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		go func() {
			io.CopyN(remote, remote, 4)
			remote.Close()
		}()
		return local, nil
	}))
	for index := range MaxTargets {
		conn, err := dialer.DialContext(context.Background(), "tcp", fmt.Sprintf("10.0.%d.%d:443", index/256, index%256))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
			b.Fatal(err)
		}
		if index < benchLive {
			b.Cleanup(func() { conn.Close() })
		} else {
			conn.Close()
		}
	}
	return registry
}

// BenchmarkConnections is one listing of the live connections of a rule of MaxTargets targets.
func BenchmarkConnections(b *testing.B) {
	registry := benchRule(b)
	b.Run("list", func(b *testing.B) {
		for b.Loop() {
			registry.Connections("")
		}
	})
	b.Run("json", func(b *testing.B) {
		for b.Loop() {
			if _, err := json.Marshal(registry.Connections("")); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkScrape is one scrape of a rule of MaxTargets targets.
func BenchmarkScrape(b *testing.B) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(NewCollector(benchRule(b)))
	for b.Loop() {
		if _, err := reg.Gather(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDialDuringListings is a connection opened and closed while listings of the connections of a rule
// follow each other: registering and dropping a live connection waits for a listing that holds the registry.
func BenchmarkDialDuringListings(b *testing.B) {
	registry := benchRule(b)
	dialer := registry.Rule("rule").Of(Entry{}).WrapDialer(bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		remote.Close()
		return local, nil
	}))
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			registry.Connections("")
		}
	}()
	for b.Loop() {
		conn, err := dialer.DialContext(context.Background(), "tcp", "10.0.0.0:443")
		if err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
	cancel()
	wg.Wait()
}
