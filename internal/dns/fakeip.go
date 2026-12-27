package dns

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/ip"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/rule"
)

// FakeRanges are the ranges of f, which CheckFakeIP checked, or the default ones; nil when f is not enabled.
func FakeRanges(f config.FakeIP) []netip.Prefix {
	if !f.Enabled {
		return nil
	}
	return value.Networks(value.OrDefault(f.Ranges, config.Default().DNS.FakeIP.Ranges))
}

// fakeIPExcluded are the blocks no fake address is taken from: those no route of a TUN reaches, see DefaultExclude of
// github.com/wzshiming/tun, and the IPv4 network 0.0.0.0/8.
var fakeIPExcluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/8"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// FakeFilter are the domains of f answered by the servers: those of Filter or the default ones, then more, such as those
// of no_proxy and the hosts of the servers, in lower case, without repeats.
func FakeFilter(f config.FakeIP, more []string) []string {
	filter := slices.Concat(value.OrDefault(f.Filter, config.Default().DNS.FakeIP.Filter), more)
	for i, domain := range filter {
		filter[i] = strings.ToLower(domain)
	}
	slices.Sort(filter)
	return slices.Compact(filter)
}

// CheckFakeIP checks f, named field: ranges that are networks of at least four addresses, one per family, out of
// fakeIPExcluded, and filter domains the rules can write.
func CheckFakeIP(f config.FakeIP, field string) error {
	seen := make(map[ip.Family]bool, 2)
	for index, text := range f.Ranges {
		name := config.Errorf("%s[%d] %q", config.Term(field+".ranges"), index, text)
		network, err := netip.ParsePrefix(text)
		if err != nil || network.Addr().Zone() != "" || network.Addr().Is4In6() {
			return config.Errorf("%w must be a network, as 198.19.0.0/16", name)
		}
		if network.Masked() != network {
			return config.Errorf("%w must be a network, as %s, without the bits of an address", name, network.Masked())
		}
		family := ip.FamilyOf(network.Addr().Is4())
		if seen[family] {
			return config.Errorf("%w is the second range of its family, one per family is allowed", name)
		}
		seen[family] = true
		if network.Bits() > family.PeerBits {
			return config.Errorf("%w holds too few addresses, an IPv4 range must be /30 or wider and an IPv6 one /126 or wider", name)
		}
		for _, excluded := range fakeIPExcluded {
			if excluded.Overlaps(network) {
				return config.Errorf("%w overlaps %s, whose addresses no route takes to the capture", name, excluded)
			}
		}
	}
	for index, domain := range f.Filter {
		if err := rule.CheckDomain(domain); err != nil {
			return config.Errorf("%s[%d] %q: %w", config.Term(field+".filter"), index, domain, err)
		}
	}
	return nil
}
