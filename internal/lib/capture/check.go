package capture

import (
	"net/netip"
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/rule"
)

// noProxyPlaceholder stands for the networks of the set no_proxy while the rules are checked, which the config does not
// know: 100::/64, the discard prefix, which no rule names; fakeIPPlaceholders for those of fake_ip, the default ranges
// of both families, as the rules may be checked before fake IP is turned on; tunAddressesPlaceholders for those of
// tun_addresses, the TUN's default addresses; ipOffPlaceholders for those of ip_off, a public network of each family that
// hardly any rule names: it holds one family or none, so that a rule after it for the public addresses is reached.
var (
	noProxyPlaceholder       = netip.MustParsePrefix("100::/64")
	fakeIPPlaceholders       = []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16"), netip.MustParsePrefix("fd00:6a77:7761:1::/64")}
	tunAddressesPlaceholders = TUNAddressHosts(nil)
	ipOffPlaceholders        = []netip.Prefix{netip.MustParsePrefix("223.255.255.0/24"), netip.MustParsePrefix("3ffe:ffff::/32")}
)

// CheckRules checks the rules of the TUN or of TPROXY, as github.com/wzshiming/netflow/rule parses and checks them, and
// the sets they name: a rule that does not parse, names a set that sets has not, or is never reached, and rules that capture
// nothing. The entry takes them as they are written, or else defaults, which are checked the same way.
func CheckRules(prefix string, rules []string, sets []config.NetworkSet, defaults []string) error {
	resolved, err := resolveRuleSets(prefix, sets)
	if err != nil {
		return err
	}
	parsed := make([]rule.Rule, 0, len(rules))
	for index, text := range rules {
		r, err := rule.Parse(text)
		if err != nil {
			return config.Errorf("%s[%d]: %w", config.Term(prefix+".rules"), index, err)
		}
		for _, name := range slices.Concat(r.Sets, r.SourceSets) {
			if _, ok := resolved[name]; !ok && name != rule.Reserved {
				return config.Errorf("%s[%d] %q names the set %q, which sets has not", config.Term(prefix+".rules"), index, text, name)
			}
		}
		parsed = append(parsed, r)
	}
	if len(parsed) != 0 {
		if err := rule.Check(parsed, resolved); err != nil {
			return config.Errorf("%s: %w", config.Term(prefix+".rules"), err)
		}
		return nil
	}
	for _, text := range defaults {
		r, err := rule.Parse(text)
		if err != nil {
			return config.Errorf("%s: the default rule %q: %w", config.Term(prefix), text, err)
		}
		parsed = append(parsed, r)
	}
	if err := rule.Check(Reachable(parsed, resolved), resolved); err != nil {
		return config.Errorf("%s: the default rules: %w", config.Term(prefix), err)
	}
	return nil
}

// checkNetworks checks that every entry is an IP or a CIDR.
func checkNetworks(prefix string, list []string) error {
	for index, entry := range list {
		if _, err := value.ParseNetwork(entry); err != nil {
			return config.Errorf("%s[%d] %q must be an IP or a CIDR", config.Term(prefix), index, entry)
		}
	}
	return nil
}

// resolveRuleSets returns sets, no_proxy, fake_ip, tun_addresses and ip_off, as the rules of an entry name them, checking each.
func resolveRuleSets(prefix string, sets []config.NetworkSet) (rule.Sets, error) {
	resolved := rule.Sets{
		NoProxySet: {noProxyPlaceholder}, FakeIPSet: fakeIPPlaceholders, TUNAddressesSet: tunAddressesPlaceholders,
		IPOffSet: ipOffPlaceholders,
	}
	section := prefix + ".sets"
	err := value.CheckNames(section, sets, func(section, name string) error {
		if name == NoProxySet || name == FakeIPSet || name == TUNAddressesSet || name == IPOffSet {
			return config.Errorf("%s: %q is a word of the rules and cannot be defined", config.Term(section), name)
		}
		if err := rule.CheckName(name); err != nil {
			return config.Errorf("%s: %w", config.Term(section), err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, set := range sets {
		field := value.Item(section, set.Name) + ".networks"
		if len(set.Networks) == 0 {
			return nil, config.Errorf("%s has no IP or CIDR", config.Term(field))
		}
		if err := checkNetworks(field, set.Networks); err != nil {
			return nil, err
		}
		for _, entry := range set.Networks {
			network, _ := value.ParseNetwork(entry)
			resolved[set.Name] = append(resolved[set.Name], network)
		}
	}
	if err := resolved.Check(); err != nil {
		return nil, config.Errorf("%s: %w", config.Term(prefix+".sets"), err)
	}
	return resolved, nil
}
