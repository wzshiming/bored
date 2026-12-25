package geoip

import (
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8":              true,
		"2001:4860:4860::8888": true,
		"127.0.0.1":            false,
		"127.8.9.10":           false,
		"::1":                  false,
		"::ffff:127.0.0.1":     false,
		"10.1.2.3":             false,
		"172.16.0.1":           false,
		"192.168.1.1":          false,
		"fd00::1":              false,
		"169.254.1.1":          false,
		"fe80::1":              false,
		"100.64.0.1":           false,
		"224.0.0.251":          false,
		"ff02::fb":             false,
		"0.0.0.0":              false,
		"::":                   false,
		"255.255.255.255":      false,
	} {
		if got := Public(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Public(%s) = %v, want %v", addr, got, want)
		}
	}
	if Public(netip.Addr{}) {
		t.Error("Public(zero) = true")
	}
}

func TestNamable(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "192.168.1.1": true, "fd00::1": true, "100.64.0.1": true,
		"127.0.0.1": false, "169.254.0.1": false, "224.0.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
	} {
		if got := namable(netip.MustParseAddr(addr)); got != want {
			t.Errorf("namable(%s) = %v, want %v", addr, got, want)
		}
	}
}
