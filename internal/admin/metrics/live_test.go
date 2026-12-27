package metrics

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/process/sockowner"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

// The process of a client is looked up by the transport the client reached this machine over, not that of its dial.
func TestLookupByTheTransportOfTheClient(t *testing.T) {
	registry := NewRegistry()
	var got []sockowner.Socket
	registry.lookup = func(_ context.Context, sockets []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
		got = append(got, sockets...)
		return nil, nil
	}
	registry.Sync([]Entry{{Name: "rule"}})
	for _, client := range []net.Addr{
		&net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 1002},
		nil,
		// As that of a SOCKS5 UDP association.
		&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1003},
	} {
		inner, peer := net.Pipe()
		closeOnCleanup(t, peer)
		ctx := context.Background()
		if client != nil {
			ctx = netflow.WithClientAddr(ctx, client)
		}
		connected, err := wrapDialer(registry.Rule("rule"), bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return inner, nil
		})).DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		closeOnCleanup(t, connected)
	}
	registry.Connections("")
	slices.SortFunc(got, func(a, b sockowner.Socket) int { return a.Addr.Compare(b.Addr) })
	want := []sockowner.Socket{
		{Network: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:1002")},
		{Network: "udp", Addr: netip.MustParseAddrPort("127.0.0.1:1003")},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("looked up %+v, want %+v", got, want)
	}
}

func TestLiveConnectionTraffic(t *testing.T) {
	registry := NewRegistry()
	registry.Sync([]Entry{{Name: "rule"}})
	rule := registry.Rule("rule")
	first, firstPeer := dialRulePipe(t, rule, "example.com:443")
	second, secondPeer := dialRulePipe(t, rule, "example.com:443")
	start := time.Now()
	registry.tick(start)
	transferBytes(t, first, firstPeer, 3)
	transferBytes(t, firstPeer, first, 5)
	transferBytes(t, second, secondPeer, 7)
	transferBytes(t, secondPeer, second, 11)
	registry.tick(start.Add(time.Second))
	snapshot := gather(t, registry).Rules[0]
	if len(snapshot.Connections) != 2 {
		t.Fatalf("connections = %+v, want two connections", snapshot.Connections)
	}
	for index, want := range []struct{ up, down int64 }{{3, 5}, {7, 11}} {
		connection := snapshot.Connections[index]
		if connection.Stats.Up != want.up || connection.Stats.Down != want.down || connection.Stats.RateUp != want.up || connection.Stats.RateDown != want.down {
			t.Fatalf("connection %d = %+v, want up/rate_up %d and down/rate_down %d", index, connection, want.up, want.down)
		}
		if connection.Client != "" {
			t.Fatalf("client = %q, want absent address", connection.Client)
		}
	}
	if len(snapshot.Targets) != 1 {
		t.Fatalf("targets = %+v, want one aggregate", snapshot.Targets)
	}
	if stats := snapshot.Targets[0].Stats; stats.Up != 10 || stats.Down != 16 || stats.RateUp != 10 || stats.RateDown != 16 || stats.Active != 2 || stats.Total != 2 {
		t.Fatalf("target stats = %+v, want the sum of both connections", stats)
	}
	registry.tick(start.Add(2 * time.Second))
	for _, connection := range registry.Connections("") {
		if connection.Stats.RateUp != 0 || connection.Stats.RateDown != 0 {
			t.Fatalf("idle connection rates = %+v, want zero", connection)
		}
	}
}
