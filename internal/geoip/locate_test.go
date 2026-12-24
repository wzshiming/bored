package geoip

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/wzshiming/bored/internal/ways/route"
)

// An address that is not public is private whatever the databases know, and a domain has no address while none is resolved.
func TestLocate(t *testing.T) {
	r := NewResolver()
	if location, err := r.Locate(context.Background(), netip.MustParseAddr("192.168.1.1")); err != nil || location != (route.Location{Private: true}) {
		t.Fatalf("Locate of a private address = %+v, %v", location, err)
	}
	if location, err := r.Locate(context.Background(), netip.MustParseAddr("8.8.8.8")); !errors.Is(err, ErrDisabled) || location != (route.Location{}) {
		t.Fatalf("Locate without the databases = %+v, %v, want ErrDisabled", location, err)
	}
	if addrs, err := r.ResolveHost(context.Background(), "example.com"); !errors.Is(err, ErrNamesDisabled) || len(addrs) != 0 {
		t.Fatalf("ResolveHost = %v, %v, want ErrNamesDisabled", addrs, err)
	}
}
