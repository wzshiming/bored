package outbound

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/permuteproxy"
	_ "github.com/wzshiming/permuteproxy/protocols/all"
)

func TestBaseBoundsEachDialOfThisMachine(t *testing.T) {
	errDialed := errors.New("dialed")
	for _, network := range []string{"tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"} {
		var deadline time.Time
		var bounded bool
		base := New(bridge.DialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
			deadline, bounded = ctx.Deadline()
			return nil, errDialed
		}), localNetwork)
		start := time.Now()
		if _, err := base.DialContext(context.Background(), network, "192.0.2.1:443"); !errors.Is(err, errDialed) {
			t.Fatalf("%s: DialContext error = %v, want the dialer's", network, err)
		}
		if !bounded || deadline.Before(start.Add(DialTimeout)) || deadline.After(time.Now().Add(DialTimeout)) {
			t.Errorf("%s: dial deadline %v (set %v), want %v from the dial", network, deadline, bounded, DialTimeout)
		}
	}
}

func TestBaseKeepsTheEarlierDeadlineOfTheCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	want, _ := ctx.Deadline()
	var got time.Time
	base := New(bridge.DialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
		got, _ = ctx.Deadline()
		return nil, errors.ErrUnsupported
	}), localNetwork)
	base.DialContext(ctx, "tcp", "192.0.2.1:443")
	if !got.Equal(want) {
		t.Fatalf("dial deadline %v, want the caller's %v", got, want)
	}
}

func TestBypassFollowsTUNSupported(t *testing.T) {
	previous := tunSupported
	t.Cleanup(func() { tunSupported = previous })
	for _, supported := range []bool{false, true} {
		tunSupported = supported
		if got := bypassed(Bypass(func() netset.Prefixes { return netset.Prefixes{} })); got != supported {
			t.Errorf("tunSupported = %v: Bypass applies the bypass dialer = %v, want %v", supported, got, supported)
		}
	}
}

func TestBypassLeavesStreamListensAndOtherNetworksToLocalNetwork(t *testing.T) {
	supported := tunSupported
	tunSupported = true
	t.Cleanup(func() { tunSupported = supported })
	recorder := &localRecorder{Network: localNetwork}
	previous := localNetwork
	localNetwork = recorder
	t.Cleanup(func() { localNetwork = previous })
	base := Bypass(func() netset.Prefixes { return netset.PrefixesOf(netip.MustParsePrefix("0.0.0.0/0")) })
	listener, err := base.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener.Close()
	// A cmd: hop runs its command by dialing cmd.
	if conn, err := base.DialContext(context.Background(), "cmd", "true"); err == nil {
		conn.Close()
	}
	if want := []string{"listen tcp4", "dial cmd"}; !slices.Equal(recorder.calls, want) {
		t.Fatalf("localNetwork calls %v, want %v", recorder.calls, want)
	}
}

// bypassed tells whether base dials out of a TUN.
func bypassed(base Base) bool {
	return base.packet != bridge.ListenPacketConfig(localNetwork)
}

// localRecorder records the network of each listen and dial before passing it to Network.
type localRecorder struct {
	permuteproxy.Network
	calls []string
}

func (recorder *localRecorder) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	recorder.calls = append(recorder.calls, "listen "+network)
	return recorder.Network.Listen(ctx, network, address)
}

func (recorder *localRecorder) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	recorder.calls = append(recorder.calls, "dial "+network)
	return recorder.Network.DialContext(ctx, network, address)
}

// TestWithFakeIPTranslatesTheFakeAddresses checks that this machine, as a client through a capture of fake addresses,
// dials no fake address: a real address of its domain, and none for an address no domain holds.
func TestWithFakeIPTranslatesTheFakeAddresses(t *testing.T) {
	pool, err := fakeip.New([]netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[fakeip.Pool]
	var dialled []string
	inner := New(bridge.DialFunc(func(_ context.Context, network, address string) (net.Conn, error) {
		dialled = append(dialled, network+" "+address)
		return nil, errors.New("no network")
	}), localNetwork)
	base := inner.WithFakeIP(current.Load)
	ctx := context.Background()
	// Without a pool, as while no capture runs, every address is dialled as it is.
	base.DialContext(ctx, "tcp", "198.19.0.5:80")
	current.Store(pool)
	base.DialContext(ctx, "tcp", "127.0.0.1:80")
	if _, err := base.DialContext(ctx, "tcp", "198.19.0.5:80"); !errors.Is(err, fakeip.ErrUnknown) {
		t.Fatalf("a dial of a fake address no domain holds failed with %v, want %v", err, fakeip.ErrUnknown)
	}
	if want := []string{"tcp 198.19.0.5:80", "tcp 127.0.0.1:80"}; !slices.Equal(dialled, want) {
		t.Fatalf("dialled %q, want %q", dialled, want)
	}
}
