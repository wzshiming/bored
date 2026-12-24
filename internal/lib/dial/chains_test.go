package dial

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge"
)

// TestChainsKeepAChainAsLongAsItIsUsed gets one chain for two users, which ends with the last.
func TestChainsKeepAChainAsLongAsItIsUsed(t *testing.T) {
	var chains Chains
	var built []context.Context
	get := func(ctx context.Context) {
		t.Helper()
		if _, err := chains.Get(ctx, "", "a", func(ctx context.Context) (bridge.Dialer, error) {
			built = append(built, ctx)
			return nil, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	first, endFirst := context.WithCancel(t.Context())
	second, endSecond := context.WithCancel(t.Context())
	get(first)
	get(second)
	endFirst()
	third, endThird := context.WithCancel(t.Context())
	get(third)
	endSecond()
	if len(built) != 1 || built[0].Err() != nil {
		t.Fatalf("built %d chains, the first ended by %v", len(built), built[0].Err())
	}
	endThird()
	testutil.Eventually(t, time.Second, "the chain to end", func() bool { return built[0].Err() != nil })
	get(t.Context())
	if len(built) != 2 {
		t.Fatalf("built %d chains, want another once none was used", len(built))
	}
}

// TestAChainLastsAsLongAsWhatExtendsIt ends the user of a trunk and of a chain that extends it, in any order, as another
// gets both: what it got is never on a trunk that ended.
func TestAChainLastsAsLongAsWhatExtendsIt(t *testing.T) {
	for range 2000 {
		var chains Chains
		var trunk context.Context
		get := func(ctx context.Context) (below context.Context) {
			build := func(of *context.Context) func(context.Context) (bridge.Dialer, error) {
				return func(ctx context.Context) (bridge.Dialer, error) {
					*of = ctx
					return nil, nil
				}
			}
			if _, err := chains.Get(ctx, "", "a", build(&trunk)); err != nil {
				t.Fatal(err)
			}
			if _, err := chains.Get(ctx, "a", "a b", func(context.Context) (bridge.Dialer, error) { return nil, nil }); err != nil {
				t.Fatal(err)
			}
			chains.mu.Lock()
			defer chains.mu.Unlock()
			if extension := chains.kept["a b"]; extension.trunk != chains.kept["a"] {
				t.Fatal("the extension is on another trunk than the one kept")
			}
			return trunk
		}
		before, end := context.WithCancel(t.Context())
		get(before)
		end()
		after, endAfter := context.WithCancel(t.Context())
		if below := get(after); below.Err() != nil {
			t.Fatal("the trunk ended while it is used")
		}
		endAfter()
	}
}

// A stream over a Unix socket is held as a stream, so that a copy goes to it as it goes to a TCP conn.
func TestHoldConnOfAUnixStream(t *testing.T) {
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Skip(err)
	}
	defer listener.Close()
	conn, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	released := false
	held := holdConn(conn, func() { released = true })
	if _, ok := held.(net.PacketConn); ok {
		t.Errorf("a stream is held as a %T, a net.PacketConn", held)
	}
	if held.Close(); !released {
		t.Error("the hop is not released with the conn")
	}
}
