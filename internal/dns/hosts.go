package dns

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/netflow/rule"
)

// HostEntries are the entries of the Hosts of the resolver, which Check checked, by domain in order, as package
// hosts maps them: an address that does not parse is left out.
func HostEntries(r config.Resolver) []hosts.Entry {
	entries := make([]hosts.Entry, 0, len(r.Hosts))
	for _, domain := range slices.Sorted(maps.Keys(r.Hosts)) {
		entry := hosts.Entry{Domain: domain}
		for _, text := range r.Hosts[domain] {
			if addr, err := netip.ParseAddr(text); err == nil {
				entry.Addresses = append(entry.Addresses, addr)
			}
		}
		entries = append(entries, entry)
	}
	return entries
}

// checkHosts checks the hosts of the dns settings, named name: domains the rules can write, each with one address
// or more, IPv4 or IPv6 ones without a zone, that do not repeat.
func checkHosts(name string, entries map[string][]string) error {
	for _, domain := range slices.Sorted(maps.Keys(entries)) {
		field := fmt.Sprintf("%s[%q]", name, domain)
		if err := rule.CheckDomain(domain); err != nil {
			return config.Errorf("%s: %w", config.Term(field), err)
		}
		addresses := entries[domain]
		if len(addresses) == 0 {
			return config.Errorf("%s has no address, give one or more, as 192.0.2.1", config.Term(field))
		}
		seen := make(map[netip.Addr]int, len(addresses))
		for index, text := range addresses {
			addr, err := netip.ParseAddr(text)
			if err != nil || addr.Zone() != "" {
				return config.Errorf("%s[%d] %q must be an IP address, as 192.0.2.1 or 2001:db8::1", config.Term(field), index, text)
			}
			if first, ok := seen[addr.Unmap()]; ok {
				return config.Errorf("%s[%d] %q repeats %s[%d]", config.Term(field), index, text, config.Term(field), first)
			}
			seen[addr.Unmap()] = index
		}
	}
	return nil
}
