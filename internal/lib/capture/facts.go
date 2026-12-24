package capture

import (
	"encoding/json"
	"maps"
	"net/netip"
	"slices"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/netflow/rule"
)

// Facts are what the captures of a configuration go by beside their own sections. The zero value has no no_proxy and
// no fake addresses.
type Facts struct {
	// NoProxy is the no_proxy list, whose IPs and CIDRs are the set NoProxySet.
	NoProxy []string
	// FakeRanges are the ranges of the fake addresses, the set FakeIPSet, none when off.
	FakeRanges []netip.Prefix
	// TUNHosts are the TUN's own addresses, the set TUNAddressesSet, none while it does not run.
	TUNHosts []netip.Prefix
	// IP is the IP families the captures use, of which the one turned off is the set IPOffSet.
	IP config.IP
}

// RuleSet is the rules of a capture as it takes them, and the sets they name.
type RuleSet struct {
	Rules []rule.Rule
	Sets  rule.Sets
	// Key tells two rule sets apart, by what they are made of: the texts of the rules, the sets and the networks of
	// no_proxy.
	Key string
}

// RuleSet parses texts, the validated rules of the TUN or of TPROXY, skipping any that does not parse, with the sets
// they name: those of sets, those the runtime fills, see filledSets, and the set no_proxy of the IPs and CIDRs of
// f.NoProxy. Without any, a rule leaves no_proxy out, see withoutSet; so it does the
// others the runtime fills. A rule that one before it leaves
// unreached is left out as well, see
// Reachable.
func (f Facts) RuleSet(texts []string, sets map[string][]string) RuleSet {
	sets = f.filledSets(texts, sets)
	noProxy := BypassPrefixes(f.NoProxy)
	key, _ := json.Marshal(struct {
		Rules   []string
		Sets    map[string][]string
		NoProxy []netip.Prefix
	}{texts, sets, noProxy})

	parsed := rule.Sets{}
	for name, list := range sets {
		parsed[name] = networks(list)
	}
	if len(noProxy) != 0 {
		parsed[NoProxySet] = noProxy
	}
	var rules []rule.Rule
	for _, text := range texts {
		r, err := rule.Parse(text)
		if err != nil {
			continue
		}
		ok := true
		for _, name := range []string{NoProxySet, FakeIPSet, TUNAddressesSet, IPOffSet} {
			if ok && len(parsed[name]) == 0 {
				r, ok = withoutSet(r, name)
			}
		}
		if ok {
			rules = append(rules, r)
		}
	}
	if len(parsed) == 0 {
		parsed = nil
	}
	return RuleSet{Rules: Reachable(rules, parsed), Sets: parsed, Key: string(key)}
}

// filledSets returns sets with those the rules name that the runtime fills: fake_ip holding the ranges of the fake
// addresses, none while fake IP is off; tun_addresses, see TUNAddressesSet; and ip_off, see IPOffSet.
func (f Facts) filledSets(rules []string, sets map[string][]string) map[string][]string {
	sets = maps.Clone(sets)
	if sets == nil {
		sets = map[string][]string{}
	}
	put := func(name string, prefixes []netip.Prefix) {
		if len(prefixes) == 0 {
			delete(sets, name)
			return
		}
		sets[name] = PrefixTexts(prefixes)
	}
	put(FakeIPSet, f.FakeRanges)
	// These are there for the rules that name them alone: turning the TUN or a family off changes nothing for others.
	named := func(name string) bool {
		return slices.ContainsFunc(rules, func(text string) bool {
			r, err := rule.Parse(text)
			return err == nil && namesSet(r, name)
		})
	}
	if named(TUNAddressesSet) {
		put(TUNAddressesSet, f.TUNHosts)
	}
	if named(IPOffSet) {
		put(IPOffSet, ipOff(f.IP))
	}
	return sets
}

// namesSet reports whether r names the set name, as @name.
func namesSet(r rule.Rule, name string) bool {
	return slices.Contains(r.Sets, name) || slices.Contains(r.SourceSets, name)
}

// withoutSet returns r without the set name among its destinations and its sources, for want of its networks, as of
// no_proxy or fake_ip; ok is false when the rule named no other destination, or no other source, which it would then
// match all.
func withoutSet(r rule.Rule, name string) (_ rule.Rule, ok bool) {
	isSet := func(set string) bool { return set == name }
	if slices.Contains(r.Sets, name) {
		r.Sets = slices.DeleteFunc(slices.Clone(r.Sets), isSet)
		if len(r.Sets) == 0 {
			if len(r.Destinations) == 0 && len(r.Domains) == 0 && !r.Local {
				return r, false
			}
			r.Sets = nil
		}
	}
	if slices.Contains(r.SourceSets, name) {
		r.SourceSets = slices.DeleteFunc(slices.Clone(r.SourceSets), isSet)
		if len(r.SourceSets) == 0 {
			if len(r.Sources) == 0 {
				return r, false
			}
			r.SourceSets = nil
		}
	}
	return r, true
}

// networks parses each IP or CIDR of a validated list, skipping any that does not parse.
func networks(list []string) []netip.Prefix {
	var prefixes []netip.Prefix
	for _, entry := range list {
		if prefix, err := value.ParseNetwork(entry); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes
}

// PrefixTexts are prefixes as they are written, empty, not nil, for none.
func PrefixTexts(prefixes []netip.Prefix) []string {
	texts := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		texts = append(texts, prefix.String())
	}
	return texts
}
