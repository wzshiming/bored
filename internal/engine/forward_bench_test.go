package engine

import (
	"context"
	"net"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/admin/metrics"
	"github.com/wzshiming/bored/internal/forwards"
	"github.com/wzshiming/bored/internal/lib/listen"
)

// BenchmarkForwardCounted is the relaying of a stream by package forwards between two local TCP sockets, through a
// listener and a dialer a rule counts: what the copying of the forward costs with the counting of both conns, as one
// MiB per operation, sent by the client up to the target or by the target down to the client.
func BenchmarkForwardCounted(b *testing.B) {
	for _, test := range []struct {
		name string
		up   bool
	}{
		{name: "up", up: true},
		{name: "down"},
	} {
		b.Run(test.name, func(b *testing.B) {
			benchmarkForward(b, test.up)
		})
	}
}

// benchmarkForward sends b.N MiB through a counted forward, up from the client when up, else down from the target.
func benchmarkForward(b *testing.B, up bool) {
	registry := metrics.NewRegistry()
	entry := metrics.Entry{Name: "rule"}
	registry.Sync([]metrics.Entry{entry})
	rule := registry.Rule("rule")

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer target.Close()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer inner.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serve, err := forwards.New(ctx, config.Address(target.Addr().String()), rule.Of(entry).WrapDialer(&net.Dialer{}))
	if err != nil {
		b.Fatal(err)
	}
	go listen.Accept(rule.WrapListener(inner), serve)

	chunk := make([]byte, 1<<20)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()

	// The sender writes b.N chunks and half-closes, the receiver reads to the end: the time is the whole stream's.
	send := func(conn net.Conn) error {
		for range b.N {
			if _, err := conn.Write(chunk); err != nil {
				return err
			}
		}
		return conn.(*net.TCPConn).CloseWrite()
	}
	received := make(chan int64, 1)
	sent := make(chan error, 1)
	go func() {
		accepted, err := target.Accept()
		if err != nil {
			received <- -1
			return
		}
		defer accepted.Close()
		if up {
			received <- drain(accepted, make([]byte, len(chunk)))
			return
		}
		sent <- send(accepted)
	}()

	b.ResetTimer()
	client, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	if up {
		if err := send(client); err != nil {
			b.Fatal(err)
		}
		if n := <-received; n != int64(b.N)*int64(len(chunk)) {
			b.Fatalf("received %d bytes, want %d", n, int64(b.N)*int64(len(chunk)))
		}
		return
	}
	n := drain(client, make([]byte, len(chunk)))
	if err := <-sent; err != nil {
		b.Fatal(err)
	}
	if n != int64(b.N)*int64(len(chunk)) {
		b.Fatalf("received %d bytes, want %d", n, int64(b.N)*int64(len(chunk)))
	}
}

// drain reads conn to the end into buffer, a large one, so that the reads of the benchmark cost little next to the
// copying of the forward, and is the count of bytes it read.
func drain(conn net.Conn, buffer []byte) int64 {
	var total int64
	for {
		n, err := conn.Read(buffer)
		total += int64(n)
		if err != nil {
			return total
		}
	}
}
