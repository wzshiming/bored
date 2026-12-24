package dns

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
	"github.com/wzshiming/netflow/rule"
)

// TestCheckFakeIP covers the dns.fake_ip settings.
func TestCheckFakeIP(t *testing.T) {
	checktest.Run(t, func(f config.FakeIP) error { return CheckFakeIP(f, "dns.fake_ip") }, []checktest.Case[config.FakeIP]{
		{Name: "fake_ip_default", Value: config.FakeIP{Enabled: true}},
		{Name: "fake_ip_off_keeps_its_settings", Value: config.FakeIP{Ranges: []string{"10.10.0.0/16"}, Filter: []string{"*.corp"}}},
		{Name: "fake_ip_ranges_and_filter", Value: config.FakeIP{Enabled: true, Ranges: []string{"fd00:1::/64", "10.10.0.0/30"}, Filter: []string{"example.com", "*.example.com", "time.*.com", "*"}}},
		{
			Name:      "fake_ip_range_not_a_network",
			Value:     config.FakeIP{Ranges: []string{"198.19.0.0"}},
			WantError: `dns.fake_ip.ranges[0] "198.19.0.0" must be a network, as 198.19.0.0/16`,
		},
		{
			Name:      "fake_ip_range_with_address_bits",
			Value:     config.FakeIP{Ranges: []string{"198.19.0.1/16"}},
			WantError: `dns.fake_ip.ranges[0] "198.19.0.1/16" must be a network, as 198.19.0.0/16, without the bits of an address`,
		},
		{
			Name:      "fake_ip_range_mapped",
			Value:     config.FakeIP{Ranges: []string{"::ffff:198.19.0.0/112"}},
			WantError: `dns.fake_ip.ranges[0] "::ffff:198.19.0.0/112" must be a network, as 198.19.0.0/16`,
		},
		{
			Name:      "fake_ip_two_ranges_of_a_family",
			Value:     config.FakeIP{Ranges: []string{"198.19.0.0/16", "fd00:1::/64", "10.0.0.0/8"}},
			WantError: `dns.fake_ip.ranges[2] "10.0.0.0/8" is the second range of its family, one per family is allowed`,
		},
		{
			Name:      "fake_ip_range_too_small",
			Value:     config.FakeIP{Ranges: []string{"fd00:1::/127"}},
			WantError: `dns.fake_ip.ranges[0] "fd00:1::/127" holds too few addresses, an IPv4 range must be /30 or wider and an IPv6 one /126 or wider`,
		},
		{
			Name:      "fake_ip_range_unrouted",
			Value:     config.FakeIP{Ranges: []string{"169.254.0.0/16"}},
			WantError: `dns.fake_ip.ranges[0] "169.254.0.0/16" overlaps 169.254.0.0/16, whose addresses no route takes to the capture`,
		},
		{
			Name:      "fake_ip_filter_invalid",
			Value:     config.FakeIP{Filter: []string{"example.com", "Example.org"}},
			WantError: `dns.fake_ip.filter[1] "Example.org": ` + rule.CheckDomain("Example.org").Error(),
		},
	})
}

// TestFakeIPDefaultsHold has the defaults, written out, tell the same as none.
func TestFakeIPDefaultsHold(t *testing.T) {
	none, written := config.FakeIP{Enabled: true}, config.FakeIP{Enabled: true, Ranges: config.Default().DNS.FakeIP.Ranges, Filter: config.Default().DNS.FakeIP.Filter}
	if err := CheckFakeIP(written, "dns.fake_ip"); err != nil {
		t.Error(err)
	}
	if got, want := FakeRanges(written), FakeRanges(none); !slices.Equal(got, want) {
		t.Errorf("ActiveRanges of the defaults = %v, want %v", got, want)
	}
	if got, want := FakeFilter(written, nil), FakeFilter(none, nil); !slices.Equal(got, want) {
		t.Errorf("FakeFilter of the defaults = %q, want %q", got, want)
	}
}

func TestFakeIPRanges(t *testing.T) {
	if ranges := FakeRanges((config.FakeIP{Ranges: []string{"10.0.0.0/8"}})); ranges != nil {
		t.Errorf("ActiveRanges off = %v, want none", ranges)
	}
	want := []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:6a77:7761:1::/64")}
	if ranges := FakeRanges((config.FakeIP{Enabled: true})); !slices.Equal(ranges, want) {
		t.Errorf("ActiveRanges by default = %v, want %v", ranges, want)
	}
	want = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	if ranges := FakeRanges((config.FakeIP{Enabled: true, Ranges: []string{"10.0.0.0/8"}})); !slices.Equal(ranges, want) {
		t.Errorf("ActiveRanges = %v, want %v", ranges, want)
	}
}

// TestFakeIPFilter has the domains given beside the filter written in lower case, each once.
func TestFakeIPFilter(t *testing.T) {
	got := FakeFilter(config.FakeIP{Filter: []string{"only.example"}}, []string{"localhost", "*.localhost", "Intranet.Example", "proxy.example", "localhost"})
	want := []string{"*.localhost", "intranet.example", "localhost", "only.example", "proxy.example"}
	if !slices.Equal(got, want) {
		t.Errorf("FilterWith = %q, want %q", got, want)
	}
	if got := FakeFilter((config.FakeIP{}), nil); !slices.Equal(got, slices.Sorted(slices.Values(config.Default().DNS.FakeIP.Filter))) {
		t.Errorf("FakeFilter of the defaults = %q, want %q", got, config.Default().DNS.FakeIP.Filter)
	}
	for _, domain := range config.Default().DNS.FakeIP.Filter {
		if err := rule.CheckDomain(domain); err != nil {
			t.Errorf("the default filter %q: %v", domain, err)
		}
	}
}
