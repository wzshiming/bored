package config

import (
	"encoding/json"
	"fmt"
)

// Match is the conditions of a route. It names kinds, each with its values: a connection matches when every kind
// has a value that matches it. The values are a list, of one as of
// more. The kinds:
//
//   - domain: the domain the client asked for, as the rules of the capture write them: example.com is that domain
//     alone, *.example.com every domain under it. A client that dialled an address has the domain sniffing found.
//   - ip: the addresses of the destination, as addresses and CIDRs.
//   - geoip: the country of those addresses, as ISO 3166-1 alpha-2 codes such as cn, by the databases of
//     geoip, or "private" for the addresses that are not routed on the Internet.
//   - asn: the autonomous system announcing those addresses, by its number.
//   - list: the lists of the config, by name: the domain by their domains, the addresses by their networks.
//   - protocol: the protocol the client speaks, as sniffing tells it: tls, http, http2, ssh, socks4, socks5, quic
//     or unknown.
//   - network: tcp or udp.
//   - port: the destination port, as ports and ranges of them such as 8000-8999.
//   - source: the address the client connects from, as addresses and CIDRs.
//   - process: the process of this machine that opened the connection, by the name of its executable, as curl or
//     chrome.exe, or by its whole path; a connection from another machine matches none. It is looked up among the
//     sockets of this machine, which may need administrator rights to see the processes of other users.
//
// Beside the kinds, not, and and or put matches together, to any depth: a connection matches when it also matches
// none of not, every one of and, and one of or at least.
//
//	match:
//	  network: [tcp]                              # tcp,
//	  not:
//	  - {geoip: [cn, private]}                    # to no address in China or off the Internet,
//	  or:                                         # and either
//	  - {list: [work]}                            #   of the list,
//	  - {domain: ["*.example.com"], port: ["443"]} #   or to that port of those domains
//
// A destination given as a domain is matched by ip, geoip, asn and the networks of a list by the addresses it
// resolves to on this machine, asked only when a route before them did not decide, and not at all when
// geoip.resolve_domains is off. A connection is sniffed for a route that matches by protocol or by domain,
// whether it comes from a listener or a capture: what its client sends first tells them before it
// is dialled, as far as the routes before need it.
type Match struct {
	// Kinds are the values of each kind the match names, written beside not, and and or.
	Kinds map[string][]string `yaml:",inline" json:"-"`
	// Not are matches of which the connection matches none.
	Not Matches `yaml:"not,omitempty" json:"not,omitempty"`
	// And are matches of which the connection matches every one.
	And Matches `yaml:"and,omitempty" json:"and,omitempty"`
	// Or are matches of which the connection matches one at least.
	Or Matches `yaml:"or,omitempty" json:"or,omitempty"`
}

// The operators of a match, written beside its kinds.
const (
	opNot = "not"
	opAnd = "and"
	opOr  = "or"
)

// IsZero reports whether m has no conditions, which is not written.
func (m Match) IsZero() bool {
	return len(m.Kinds) == 0 && len(m.Not) == 0 && len(m.And) == 0 && len(m.Or) == 0
}

// MarshalJSON writes the kinds beside not, and and or, as YAML does.
func (m Match) MarshalJSON() ([]byte, error) {
	fields := make(map[string]any, len(m.Kinds)+3)
	for kind, values := range m.Kinds {
		fields[kind] = values
	}
	for name, matches := range map[string]Matches{opNot: m.Not, opAnd: m.And, opOr: m.Or} {
		if len(matches) != 0 {
			fields[name] = matches
		}
	}
	return json.Marshal(fields)
}

// UnmarshalJSON reads what MarshalJSON writes.
func (m *Match) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	*m = Match{}
	for name, raw := range fields {
		var err error
		switch name {
		case opNot:
			err = json.Unmarshal(raw, &m.Not)
		case opAnd:
			err = json.Unmarshal(raw, &m.And)
		case opOr:
			err = json.Unmarshal(raw, &m.Or)
		default:
			var values []string
			if err = json.Unmarshal(raw, &values); err == nil {
				if m.Kinds == nil {
					m.Kinds = map[string][]string{}
				}
				m.Kinds[name] = values
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// Matches are matches put together.
type Matches []Match
