package route

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/netflow/rule"
)

// The kinds the package registers.
const (
	// KindDomain matches the domain the client asked for by patterns, as the rules of a capture write them:
	// "example.com" is that domain alone, "*.example.com" every domain under it.
	KindDomain = "domain"
	// KindIP matches the addresses of the destination by addresses and CIDRs.
	KindIP = "ip"
	// KindPort matches the destination port by ports and ranges of them, as 443 and 8000-8999.
	KindPort = "port"
	// KindNetwork matches the network, tcp or udp.
	KindNetwork = "network"
	// KindProtocol matches the protocol sniffing told the connection by: tls, http, http2, ssh, socks4, socks5, quic
	// or unknown.
	KindProtocol = "protocol"
	// KindSource matches the address the client connects from by addresses and CIDRs.
	KindSource = "source"
	// KindGeoIP matches the country of the addresses of the destination by ISO 3166-1 alpha-2 codes, as cn, and the
	// addresses that are not routed on the Internet by "private".
	KindGeoIP = "geoip"
	// KindASN matches the autonomous system announcing the addresses of the destination by its number, as 13335 or AS13335.
	KindASN = "asn"
	// KindProcess matches the process of this machine that opened the connection: by the name of its executable, as
	// curl or chrome.exe, or by its whole path, a value with a path separator in it, as /usr/bin/curl. A connection
	// from another machine, or whose process cannot be told, matches no value.
	KindProcess = "process"
	// KindList matches the connection by the lists of the names, tried in their order, see Env.List: a list of domains
	// and networks, a Set, matches the domain of the destination by its domains and its addresses by its networks.
	KindList = "list"
)

// Private is the value of KindGeoIP that matches the addresses not routed on the Internet.
const Private = "private"

func init() {
	Register(Kind{Name: KindDomain, Compile: compileDomain, Sniffs: true, Cost: CostRequest})
	Register(Kind{Name: KindIP, Compile: compileIP, Cost: CostAddress})
	Register(Kind{Name: KindPort, Compile: compilePort, Cost: CostRequest})
	Register(Kind{Name: KindNetwork, Compile: compileNetwork, Values: Networks, Cost: CostRequest})
	Register(Kind{Name: KindProtocol, Compile: compileProtocol, Values: Protocols, Sniffs: true, Cost: CostRequest})
	Register(Kind{Name: KindSource, Compile: compileSource, Cost: CostRequest})
	Register(Kind{Name: KindGeoIP, Compile: compileGeoIP, Cost: CostLocation})
	Register(Kind{Name: KindASN, Compile: compileASN, Cost: CostLocation})
	Register(Kind{Name: KindProcess, Compile: compileProcess, Cost: CostProcess})
	Register(Kind{Name: KindList, Compile: compileList, Sniffs: true, Cost: CostList})
}

// result is Yes or No.
func result(ok bool) Result {
	if ok {
		return Yes
	}
	return No
}

// sniffDomain is what a condition on domains that did not match r answers: sniffing may still find its domain.
func sniffDomain(r *Request) Result {
	if r.Domain == "" && !r.Sniffed {
		return Sniff
	}
	return No
}

func compileDomain(values []string) (Condition, error) {
	var domains Domains
	for _, value := range values {
		if err := domains.AddPattern(value); err != nil {
			return nil, err
		}
	}
	return ConditionFunc(func(_ context.Context, _ *Env, r *Request) Result {
		if domains.Contains(r.Domain) {
			return Yes
		}
		return sniffDomain(r)
	}), nil
}

// compilePrefixes reads addresses and CIDRs into a set.
func compilePrefixes(values []string) (netset.Prefixes, error) {
	var b SetBuilder
	for _, value := range values {
		prefix, err := ParsePrefix(value)
		if err != nil {
			return netset.Prefixes{}, fmt.Errorf("%q is no address or CIDR, as 192.0.2.1 or 10.0.0.0/8", value)
		}
		if err := b.AddPrefix(prefix); err != nil {
			return netset.Prefixes{}, err
		}
	}
	return b.Build().addrs, nil
}

func compileIP(values []string) (Condition, error) {
	set, err := compilePrefixes(values)
	if err != nil {
		return nil, err
	}
	return ConditionFunc(func(ctx context.Context, env *Env, r *Request) Result {
		return result(slices.ContainsFunc(r.Addrs(ctx, env), set.Contains))
	}), nil
}

func compileSource(values []string) (Condition, error) {
	set, err := compilePrefixes(values)
	if err != nil {
		return nil, err
	}
	return ConditionFunc(func(_ context.Context, _ *Env, r *Request) Result {
		return result(r.Source.IsValid() && set.Contains(r.Source.Addr().Unmap().WithZone("")))
	}), nil
}

func compilePort(values []string) (Condition, error) {
	var ranges []netset.PortRange
	for _, value := range values {
		first, last, isRange := strings.Cut(value, "-")
		if !isRange {
			last = first
		}
		from, err1 := strconv.ParseUint(first, 10, 16)
		to, err2 := strconv.ParseUint(last, 10, 16)
		if err1 != nil || err2 != nil || from == 0 || from > to {
			return nil, fmt.Errorf("%q is no port or range of ports, as 443 or 8000-8999", value)
		}
		ranges = append(ranges, netset.PortRange{First: uint16(from), Last: uint16(to)})
	}
	ports := netset.PortsOf(ranges...)
	return ConditionFunc(func(_ context.Context, _ *Env, r *Request) Result {
		return result(ports.Contains(r.Port))
	}), nil
}

// Networks are the values of KindNetwork.
var Networks = []string{"tcp", "udp"}

func compileNetwork(values []string) (Condition, error) {
	for _, value := range values {
		if !slices.Contains(Networks, value) {
			return nil, fmt.Errorf("%q is neither tcp nor udp", value)
		}
	}
	return ConditionFunc(func(_ context.Context, _ *Env, r *Request) Result {
		return result(slices.Contains(values, r.Network))
	}), nil
}

// Protocols are the values of KindProtocol: the protocols sniffing tells.
var Protocols = []string{
	string(rule.TLS), string(rule.HTTP), string(rule.HTTP2), string(rule.SSH),
	string(rule.SOCKS4), string(rule.SOCKS5), string(rule.QUIC), string(rule.Unknown),
}

func compileProtocol(values []string) (Condition, error) {
	for _, value := range values {
		if !slices.Contains(Protocols, value) {
			return nil, fmt.Errorf("%q is none of the protocols %s", value, strings.Join(Protocols, ", "))
		}
	}
	return ConditionFunc(func(_ context.Context, _ *Env, r *Request) Result {
		if r.Protocol == "" && !r.Sniffed {
			return Sniff
		}
		return result(slices.Contains(values, r.Protocol))
	}), nil
}

func compileGeoIP(values []string) (Condition, error) {
	countries := make(map[string]struct{}, len(values))
	private := false
	for _, value := range values {
		code := strings.ToUpper(value)
		switch {
		case strings.EqualFold(value, Private):
			private = true
		case len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z':
			countries[code] = struct{}{}
		default:
			return nil, fmt.Errorf("%q is no country code of two letters, as cn, nor %q", value, Private)
		}
	}
	return ConditionFunc(func(ctx context.Context, env *Env, r *Request) Result {
		return result(slices.ContainsFunc(r.Locations(ctx, env), func(l Location) bool {
			if l.Private {
				return private
			}
			_, ok := countries[strings.ToUpper(l.Country)]
			return ok
		}))
	}), nil
}

func compileASN(values []string) (Condition, error) {
	numbers := make(map[uint32]struct{}, len(values))
	for _, value := range values {
		digits := value
		if len(value) > 2 && strings.EqualFold(value[:2], "AS") {
			digits = value[2:]
		}
		n, err := strconv.ParseUint(digits, 10, 32)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is no number of an autonomous system, as 13335 or AS13335", value)
		}
		numbers[uint32(n)] = struct{}{}
	}
	return ConditionFunc(func(ctx context.Context, env *Env, r *Request) Result {
		return result(slices.ContainsFunc(r.Locations(ctx, env), func(l Location) bool {
			_, ok := numbers[l.ASN]
			return ok && l.ASN != 0
		}))
	}), nil
}

// CheckListName reports why name is not the name of a list: it is made of lower-case letters, digits, "-" and "_",
// and starts with a letter or a digit.
func CheckListName(name string) error {
	ok := name != "" && name[0] != '-' && name[0] != '_' && !strings.ContainsFunc(name, func(c rune) bool {
		return !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_')
	})
	if !ok {
		return fmt.Errorf("the name %q is not made of lower-case letters, digits, \"-\" and \"_\", starting with a letter or a digit", name)
	}
	return nil
}

func compileList(values []string) (Condition, error) {
	for _, value := range values {
		if err := CheckListName(value); err != nil {
			return nil, err
		}
	}
	return ConditionFunc(func(ctx context.Context, env *Env, r *Request) Result {
		if env == nil || env.List == nil {
			return No
		}
		// The lists are looked up at each match: what a list holds changes under the routes.
		result := No
		for _, name := range values {
			list := env.List(name)
			if list == nil {
				continue
			}
			switch list.Match(ctx, env, r) {
			case Yes:
				return Yes
			case Sniff:
				result = Sniff
			}
		}
		return result
	}), nil
}
