package tun

import (
	"net/netip"
	"strings"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/ip"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/lib/value"
)

// Check checks c, named field: an address of a family ip keeps, and for a stack of the system's TCP one with a peer, is
// among its own, and its rules, or the defaults, are rules, which name its sets.
func Check(c config.TUN, field string, families config.IP) error {
	if strings.TrimSpace(c.Name) != c.Name || strings.ContainsAny(c.Name, "/\\") {
		return config.Errorf("%s %q must not contain slashes nor start or end with whitespace", config.Term(field+".name"), c.Name)
	}
	seen := make(map[ip.Family]bool, 2)
	// kept tells whether an address is of a family ip keeps, and peered whether such an address's subnet holds another
	// usable address, a peer the system's TCP needs; the default addresses are of both families, each with a peer.
	kept := len(c.Addresses) == 0
	peered := kept
	for index, address := range c.Addresses {
		prefixed, err := netip.ParsePrefix(address)
		if err != nil || prefixed.Addr().Zone() != "" {
			return config.Errorf("%s[%d] %q must be an address with its prefix length, as 198.18.0.1/30", config.Term(field+".addresses"), index, address)
		}
		// An IPv4-mapped address counts as IPv6 here, as ParsePrefix keeps it one.
		family := ip.FamilyOf(!prefixed.Addr().Is6())
		if seen[family] {
			return config.Errorf("%s[%d] %q is the second address of its family, one per family is allowed", config.Term(field+".addresses"), index, address)
		}
		seen[family] = true
		if ip.LeavesOut(families, family) {
			continue
		}
		kept = true
		if hasPeer(prefixed) {
			peered = true
		}
	}
	if !kept {
		// Every address is of the family left out, so the other one is kept.
		left, other := ip.IPv4, ip.IPv6
		if !families.IPv6.IsEnabled() {
			left, other = ip.IPv6, ip.IPv4
		}
		return config.Errorf("%s has no %s address, the one family left with %s %s: the TUN would refuse every flow it captures", config.Term(field+".addresses"), other.Name, config.Term(left.Setting), config.Term("off"))
	}
	if c.MTU != 0 && (c.MTU < 1280 || c.MTU > 65535) {
		return config.Errorf("%s %d is out of range (1280-65535)", config.Term(field+".mtu"), c.MTU)
	}
	if err := value.CheckEnum(field+".stack", c.Stack, "", config.StackSystem, config.StackMixed, config.StackGVisor); err != nil {
		return config.Errorf("%w (system, mixed or gvisor)", err)
	}
	if (c.Stack == config.StackSystem || c.Stack == config.StackMixed) && !peered {
		return config.Errorf("%s %q needs an address of a family ip keeps whose subnet holds another, as an IPv4 one of /30 or wider or an IPv6 one of /126 or wider; stack %q needs none", config.Term(field+".stack"), c.Stack, config.StackGVisor)
	}
	return capture.CheckRules(field, c.Rules, c.Sets, config.Default().TUN.Rules)
}

// hasPeer tells whether the subnet of address holds another usable address, a peer the system's TCP needs.
func hasPeer(address netip.Prefix) bool {
	return address.Bits() <= ip.FamilyOf(!address.Addr().Is6()).PeerBits
}
