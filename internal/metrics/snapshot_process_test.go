package metrics

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/process/sockowner"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
)

func TestConnectionsResolveProcess(t *testing.T) {
	dial := func(rule *Rule, client net.Addr) {
		inner, peer := net.Pipe()
		closeOnCleanup(t, peer)
		ctx := context.Background()
		if client != nil {
			ctx = netflow.WithClientAddr(ctx, client)
		}
		connected, err := wrapDialer(rule, bridge.DialFunc(func(context.Context, string, string) (net.Conn, error) {
			return inner, nil
		})).DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		closeOnCleanup(t, connected)
	}
	client := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	want := &sockowner.Process{PID: 4242, Name: "curl"}
	owners := map[sockowner.Socket]sockowner.Process{{Network: "tcp", Addr: netip.MustParseAddrPort("127.0.0.1:12345")}: *want}
	t.Run("resolution", func(t *testing.T) {
		registry := NewRegistry()
		registry.lookup = nil
		registry.Sync([]Entry{
			{Name: "local"},
			{Name: "remote", Listen: hops([]string{"ssh://user:secret@entry:22"})},
		})
		local := registry.Rule("local")
		dial(local, client)
		dial(local, &net.TCPAddr{IP: net.ParseIP("::1"), Port: 12346})
		dial(local, &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1})
		dial(registry.Rule("remote"), &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12347})
		dial(local, nil)
		for _, connection := range registry.Connections("") {
			if connection.Process != nil {
				t.Fatalf("without lookup: connection = %+v", connection)
			}
		}
		var calls atomic.Int32
		registry.lookup = func(ctx context.Context, _ []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			calls.Add(1)
			if _, ok := ctx.Deadline(); !ok {
				t.Error("lookup context has no deadline")
			}
			return owners, nil
		}
		connections := registry.Connections("")
		if calls.Load() != 1 || !reflect.DeepEqual(connections[0].Process, want) {
			t.Fatalf("first listing: calls = %d, process = %+v, want %+v", calls.Load(), connections[0].Process, want)
		}
		for _, connection := range connections {
			if connection.ID != 1 && connection.Process != nil {
				t.Fatalf("unexpected process: connection = %+v", connection)
			}
		}
		registry.Connections("")
		if calls.Load() != 1 {
			t.Fatalf("second listing: calls = %d, want 1", calls.Load())
		}
		dial(local, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12348})
		registry.Connections("")
		if calls.Load() != 2 {
			t.Fatalf("new connection: calls = %d, want 2", calls.Load())
		}
		connections[0].Process.Name = "changed"
		connections = registry.Connections("")
		if !reflect.DeepEqual(connections[0].Process, want) {
			t.Fatalf("the listing shares process storage: %+v", connections[0].Process)
		}
		for _, index := range []int{0, 2} {
			data, err := json.Marshal(connections[index])
			if err != nil {
				t.Fatal(err)
			}
			var object map[string]interface{}
			if err := json.Unmarshal(data, &object); err != nil {
				t.Fatal(err)
			}
			keys := []string{"rule", "id", "network", "client", "target", "via", "path", "started", "stats"}
			if index == 0 {
				keys = append(keys, "process")
			}
			assertKeys(t, object, keys...)
		}
	})
	t.Run("non-candidates", func(t *testing.T) {
		registry := NewRegistry()
		registry.Sync([]Entry{
			{Name: "local"},
			{Name: "remote", Listen: hops([]string{"ssh://user:secret@entry:22"})},
		})
		dial(registry.Rule("local"), &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 1})
		dial(registry.Rule("remote"), client)
		dial(registry.Rule("local"), nil)
		var calls atomic.Int32
		registry.lookup = func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			calls.Add(1)
			return owners, nil
		}
		if registry.Connections(""); calls.Load() != 0 {
			t.Fatalf("non-candidates: calls = %d, want 0", calls.Load())
		}
	})
	t.Run("error", func(t *testing.T) {
		registry := NewRegistry()
		registry.Sync([]Entry{{Name: "local"}})
		dial(registry.Rule("local"), client)
		var calls atomic.Int32
		registry.lookup = func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			calls.Add(1)
			return nil, errors.New("boom")
		}
		// Tried again at each listing, up to processLookupAttempts, and then no more.
		for listing := range processLookupAttempts + 2 {
			connection := registry.Connections("")[0]
			if want := int32(min(listing+1, processLookupAttempts)); calls.Load() != want || connection.Process != nil {
				t.Fatalf("listing %d after failed lookups: calls = %d, want %d; connection = %+v", listing, calls.Load(), want, connection)
			}
		}
	})
	t.Run("error and then owners", func(t *testing.T) {
		registry := NewRegistry()
		registry.Sync([]Entry{{Name: "local"}})
		dial(registry.Rule("local"), client)
		var calls atomic.Int32
		registry.lookup = func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			if calls.Add(1) == 1 {
				return nil, context.DeadlineExceeded
			}
			return owners, nil
		}
		if connection := registry.Connections("")[0]; connection.Process != nil {
			t.Fatalf("timed-out lookup: connection = %+v", connection)
		}
		if process := registry.Connections("")[0].Process; calls.Load() != 2 || !reflect.DeepEqual(process, want) {
			t.Fatalf("lookup after a timeout: calls = %d, process = %+v, want %+v", calls.Load(), process, want)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		registry := NewRegistry()
		registry.Sync([]Entry{{Name: "local"}})
		dial(registry.Rule("local"), client)
		var calls atomic.Int32
		registry.lookup = func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			calls.Add(1)
			return nil, sockowner.ErrUnsupported
		}
		for range 2 {
			if connection := registry.Connections("")[0]; calls.Load() != 1 || connection.Process != nil {
				t.Fatalf("unsupported lookup: calls = %d, connection = %+v", calls.Load(), connection)
			}
		}
	})
	t.Run("concurrency", func(t *testing.T) {
		registry := NewRegistry()
		registry.Sync([]Entry{{Name: "local"}})
		dial(registry.Rule("local"), client)
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		var calls atomic.Int32
		registry.lookup = func(context.Context, []sockowner.Socket) (map[sockowner.Socket]sockowner.Process, error) {
			calls.Add(1)
			started <- struct{}{}
			<-release
			return owners, nil
		}
		resolved := make(chan []RuleConnection, 1)
		go func() { resolved <- registry.Connections("") }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("lookup did not start")
		}
		skipped := make(chan []RuleConnection, 1)
		go func() { skipped <- registry.Connections("") }()
		select {
		case connections := <-skipped:
			if connection := connections[0]; connection.Process != nil {
				t.Fatalf("in-flight lookup: connection = %+v", connection)
			}
		case <-time.After(time.Second):
			t.Fatal("a concurrent listing blocked on lookup")
		}
		written := make(chan struct{})
		go func() { registry.tick(time.Now()); close(written) }()
		select {
		case <-written:
		case <-time.After(time.Second):
			t.Fatal("writer blocked on lookup")
		}
		close(release)
		select {
		case connections := <-resolved:
			if process := connections[0].Process; calls.Load() != 1 || !reflect.DeepEqual(process, want) {
				t.Fatalf("resolved lookup: calls = %d, process = %+v, want %+v", calls.Load(), process, want)
			}
		case <-time.After(time.Second):
			t.Fatal("the resolving listing did not finish")
		}
	})
}
