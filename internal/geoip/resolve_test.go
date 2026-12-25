package geoip

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestResolve(t *testing.T) {
	addr := netip.MustParseAddr("2001:4860:4860::8888")
	f := &fakeDB{country: map[netip.Addr]string{addr: "US"}}
	r := f.resolver()

	want := Info{Country: "US", ASN: 15169, Org: "GOOGLE"}
	if info, err := r.Resolve(context.Background(), addr); err != nil || info != want {
		t.Fatalf("Resolve = %+v, %v, want %+v", info, err, want)
	}
	// The answer is cached.
	if info, err := r.Resolve(context.Background(), addr); err != nil || info != want || f.calls != 1 {
		t.Fatalf("Resolve = %+v, %v, database read %d times", info, err, f.calls)
	}
}

// An IPv4-mapped address is located as the IPv4 one.
func TestResolveMapped(t *testing.T) {
	addr := netip.MustParseAddr("8.8.8.8")
	f := &fakeDB{country: map[netip.Addr]string{addr: "US"}}
	r := f.resolver()
	for _, addr := range []netip.Addr{netip.MustParseAddr("::ffff:8.8.8.8"), addr} {
		if info, err := r.Resolve(context.Background(), addr); err != nil || info.Country != "US" {
			t.Fatalf("Resolve(%s) = %+v, %v", addr, info, err)
		}
	}
	if f.calls != 1 {
		t.Fatalf("database read %d times, want 1", f.calls)
	}
}

func TestResolveCanceled(t *testing.T) {
	f := &fakeDB{block: make(chan struct{})}
	defer close(f.block)
	r := f.resolver()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(ctx, netip.MustParseAddr("8.8.4.4")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}
