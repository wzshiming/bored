package tproxy

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheck covers the tproxy settings.
func TestCheck(t *testing.T) {
	checktest.Run(t, func(c config.TPROXY) error { return Check(c, "tproxy") }, []checktest.Case[config.TPROXY]{
		{Name: "tproxy_settings", Value: config.TPROXY{
			Backend: "pf",
			Rules:   append([]string{"capture:udp->853", "office=tcp->192.168.1.1,@office", "pass:udp->3478", "reject:quic", "pass:tls->example.com:443<-@office"}, config.Default().TPROXY.Rules...),
			Sets:    []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8", "fd00::/8", "192.0.2.1"}}},
		}},
		{Name: "tproxy_iptables", Value: config.TPROXY{Backend: "iptables"}},
		{Name: "tproxy_nftables", Value: config.TPROXY{Backend: "nftables"}},
		{Name: "tproxy_default_rules", Value: config.TPROXY{Rules: config.Default().TPROXY.Rules}},
		{Name: "tproxy_public_rule_after_ip_off", Value: config.TPROXY{Rules: []string{"reject->@ip_off", "tcp->8.8.8.8", "tcp->[2606:4700::1111]:443"}}},
		{Name: "tproxy_ip_off_set", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "ip_off", Networks: []string{"10.0.0.0/8"}}}}, WantError: `tproxy.sets: "ip_off" is a word of the rules and cannot be defined`},
		{Name: "tproxy_windivert", Value: config.TPROXY{Backend: "windivert"}},
		{Name: "tproxy_unreachable_rule", Value: config.TPROXY{Rules: []string{"udp->53", "capture:udp->53"}}, WantError: `tproxy.rules: rule 2 "udp->53" is never reached, rule 1 "udp->53" before it matches all of its traffic`},
		{Name: "tproxy_unknown_backend", Value: config.TPROXY{Backend: "nft"}, WantError: `tproxy.backend "nft" is unknown`},
		{Name: "tproxy_bad_rule", Value: config.TPROXY{Rules: []string{"tcp", "drop:udp"}}, WantError: `tproxy.rules[1]: rule "drop:udp": unknown "drop", the head of a rule is the action, capture, pass or reject, then the network, tcp or udp, or the protocol, tls, http, http2, ssh, socks4, socks5, quic, unknown, each optional and in lower case`},
		{Name: "tproxy_unknown_set", Value: config.TPROXY{Rules: []string{"pass->@office", "tcp"}}, WantError: `tproxy.rules[0] "pass->@office" names the set "office", which sets has not`},
		{Name: "tproxy_unknown_source_set", Value: config.TPROXY{Rules: []string{"tcp<-@lan"}}, WantError: `tproxy.rules[0] "tcp<-@lan" names the set "lan", which sets has not`},
		{Name: "tproxy_bad_set_name", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "1st", Networks: []string{"10.0.0.0/8"}}}}, WantError: `tproxy.sets: the name "1st" is not made of lower-case letters, digits, "-" and "_", starting with a letter`},
		{Name: "tproxy_word_set_name", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "local", Networks: []string{"10.0.0.0/8"}}}}, WantError: `tproxy.sets: the name "local" is a word of the rules`},
		{Name: "tproxy_no_proxy_set", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "no_proxy", Networks: []string{"10.0.0.0/8"}}}}, WantError: `tproxy.sets: "no_proxy" is a word of the rules and cannot be defined`},
		{Name: "tproxy_empty_set", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "office", Networks: nil}}}, WantError: `tproxy.sets[office].networks has no IP or CIDR`},
		{Name: "tproxy_bad_set_network", Value: config.TPROXY{Sets: []config.NetworkSet{{Name: "office", Networks: []string{"lan"}}}}, WantError: `tproxy.sets[office].networks[0] "lan" must be an IP or a CIDR`},
	})
}
