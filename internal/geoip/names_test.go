package geoip

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestValidHost(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com":      true,
		"example.com.":     true,
		"localhost":        true,
		"_srv.example.com": true,
		"a-b.c":            true,
		"":                 false,
		"1.2.3.4":          false,
		"::1":              false,
		"-a.com":           false,
		"a..com":           false,
		"virtual://x":      false,
		"exa mple.com":     false,
	} {
		if got := ValidHost(host); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestResolveHost(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("93.184.215.14"), netip.MustParseAddr("2606:2800:21f:cb07:6820:80da:af6b:8b2c")}
	missing := errors.New("no such host")
	r := (&fakeDB{}).resolver()
	r.settings.ResolveNames = true
	asked := 0
	r.queryHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		asked++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("a resolution has no deadline")
		}
		if host != "example.com" {
			return nil, missing
		}
		return addrs, nil
	}
	if got, err := r.ResolveHost(context.Background(), "Example.COM."); err != nil || !slices.Equal(got, addrs) {
		t.Fatalf("ResolveHost = %v, %v, want %v", got, err, addrs)
	}
	if _, err := r.ResolveHost(context.Background(), "nx.example"); !errors.Is(err, missing) {
		t.Fatalf("ResolveHost of no host = %v", err)
	}

	// Turning resolution off keeps the databases and asks nothing.
	l := r.readers
	settings := r.settings
	settings.ResolveNames = false
	if err := r.Configure(settings); err != nil {
		t.Fatal(err)
	}
	if r.readers != l {
		t.Fatal("toggling name resolution replaced the databases")
	}
	if _, err := r.ResolveHost(context.Background(), "example.com"); !errors.Is(err, ErrNamesDisabled) || asked != 2 {
		t.Fatalf("ResolveHost err = %v after %d queries", err, asked)
	}
	settings.ResolveNames = true
	if err := r.Configure(settings); err != nil {
		t.Fatal(err)
	}
	if got, err := r.ResolveHost(context.Background(), "example.com"); err != nil || len(got) != 2 {
		t.Fatalf("ResolveHost = %v, %v once it is on again", got, err)
	}
}
