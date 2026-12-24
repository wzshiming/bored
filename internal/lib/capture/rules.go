package capture

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// NoProxySet is the set of the TUN and TPROXY rules that holds the IP and CIDR entries of no_proxy.
const NoProxySet = "no_proxy"

// FakeIPSet is the set of the TUN and TPROXY rules that holds the ranges of the fake addresses, see FakeIP: none while
// fake IP is off, when a rule that names it alone matches nothing and is left out.
const FakeIPSet = "fake_ip"

// TUNAddressesSet is the set of the TUN and TPROXY rules that holds the TUN's own addresses, none while it does not run.
// What the system routes into the TUN leaves from one of them, unless its socket is bound to another; a socket bound to an
// interface, as WebRTC binds one to each, leaves through that interface past the routes of the TUN. So the default rules
// of TPROXY let through what comes from these addresses, the share of the TUN, DNS queries and the fake addresses included,
// and capture the rest wherever it leaves. It is one rule for both IP families and every system: macOS takes no answer of
// the TPROXY relay to a TUN's IPv6 address, which comes through lo0, so the UDP of these addresses must reach the TUN
// rather than the relay.
const TUNAddressesSet = "tun_addresses"

// TUNAddressHosts are the TUN's own addresses of addresses, those of tun.addresses, as host prefixes, the set
// TUNAddressesSet; the default ones when addresses is empty.
func TUNAddressHosts(addresses []string) []netip.Prefix {
	var hosts []netip.Prefix
	for _, text := range value.OrDefault(addresses, config.Default().TUN.Addresses) {
		if p, err := netip.ParsePrefix(text); err == nil {
			hosts = append(hosts, netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
		}
	}
	return hosts
}

// IPOffSet is the set of the TUN and TPROXY rules that holds the public addresses of the family ip turns off, all of it but
// the blocks reserved by the IANA, @reserved; none with both on. The packet filter refuses a connection to them at its
// first packet, so that a client falls back to the other family at once, instead of connecting to the relay of TPROXY,
// which only then refuses it. A datagram is dropped, as the relay would.
//
// It is not the whole family: the rules before may let some of the reserved blocks through that the packet filter does not
// match, as 192.0.2.0/24 or ::1/128, which tproxy leaves to the relay, and a reject of the whole family after them would be
// left to the relay as well.
const IPOffSet = "ip_off"

// publicPrefixes are the public networks of a family, IPv6 when is6: the blocks reserved by the IANA taken out of the whole
// of IPv4, or of 2000::/3, the global unicast addresses of IPv6, which the Internet routes. The rest of IPv6 is unassigned
// or reserved, and splitting ::/0 around its narrow reserved blocks, as ::1/128, would take hundreds of networks.
func publicPrefixes(is6 bool) []netip.Prefix {
	all := netip.MustParsePrefix("0.0.0.0/0")
	if is6 {
		all = netip.MustParsePrefix("2000::/3")
	}
	var reserved []netip.Prefix
	for _, p := range rule.ReservedPrefixes() {
		if p.Addr().Is6() == is6 {
			reserved = append(reserved, p)
		}
	}
	return netset.PrefixesOf(all).Difference(netset.PrefixesOf(reserved...)).Prefixes()
}

// ipOff are the networks of IPOffSet by families.
func ipOff(families config.IP) []netip.Prefix {
	var off []netip.Prefix
	if !families.IPv4.IsEnabled() {
		off = append(off, publicPrefixes(false)...)
	}
	if !families.IPv6.IsEnabled() {
		off = append(off, publicPrefixes(true)...)
	}
	return off
}

// Reachable is rules less each rule that one before it leaves unreached, matching all of its traffic, as rule.Check
// finds it: such as a rule that one before it already decides, or one that the
// networks of an empty no_proxy no longer set apart. Such a rule matches nothing, and would keep the rules from being
// installed.
func Reachable(rules []rule.Rule, sets rule.Sets) []rule.Rule {
	kept := make([]rule.Rule, 0, len(rules))
	for _, r := range rules {
		candidate := append(slices.Clone(kept), r)
		if err := rule.Check(candidate, sets); err != nil &&
			strings.HasPrefix(err.Error(), fmt.Sprintf("rule %d ", len(candidate))) && strings.Contains(err.Error(), " is never reached, ") {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}
