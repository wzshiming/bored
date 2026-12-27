package bored

import (
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
)

func TestListFormats(t *testing.T) {
	formats := ListFormats()
	names := make([]string, len(formats))
	for i, format := range formats {
		names[i] = format.Name
	}
	if want := []string{"abp", "auto", "autoproxy", "clash", "geoip", "geosite", "singbox", "text"}; !slices.Equal(names, want) {
		t.Fatalf("ListFormats() are %q, want %q", names, want)
	}
	if want := []string{"attribute", "behavior", "code"}; !slices.Equal(formats[1].Options, want) {
		t.Errorf("auto takes %q, want %q", formats[1].Options, want)
	}
}

func TestRouteKinds(t *testing.T) {
	kinds := map[string]RouteKind{}
	for _, kind := range RouteKinds() {
		kinds[kind.Name] = kind
	}
	if got := kinds["network"]; !slices.Equal(got.Values, []string{"tcp", "udp"}) || got.Sniffs {
		t.Errorf("network is %+v", got)
	}
	if got := kinds["protocol"]; !slices.Contains(got.Values, "quic") || !got.Sniffs {
		t.Errorf("protocol is %+v", got)
	}
	if got, ok := kinds["geoip"]; !ok || got.Values != nil {
		t.Errorf("geoip is %+v", got)
	}
}

// TestSourcesAreValid checks that Validate takes every database the sources name.
func TestSourcesAreValid(t *testing.T) {
	country, asn := CountrySources(), ASNSources()
	if len(country) == 0 || len(asn) == 0 {
		t.Fatalf("got %q and %q", country, asn)
	}
	for _, name := range country {
		if err := Validate(&config.Config{GeoIP: config.GeoIP{Country: name}}); err != nil {
			t.Error(err)
		}
	}
	for _, name := range asn {
		if err := Validate(&config.Config{GeoIP: config.GeoIP{ASN: name}}); err != nil {
			t.Error(err)
		}
	}
}
