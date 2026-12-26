package tun

import (
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

// TestCheck covers the tun settings.
func TestCheck(t *testing.T) {
	checktest.Run(t, settings.check, []checktest.Case[settings]{
		{Name: "tun_settings", Value: settings{tun: config.TUN{
			Name:         "utun9",
			Addresses:    []string{"10.99.0.1/24", "fd00::1/64"},
			MTU:          1400,
			Rules:        append([]string{"office=tcp->@office", "reject:quic", "pass:ssh"}, config.Default().TUN.Rules...),
			Sets:         []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8", "fd00::/8", "192.0.2.1"}}},
			StrictRoutes: true,
			Stack:        "mixed",
		}}},
		{Name: "tun_gvisor_stack", Value: settings{tun: config.TUN{Stack: "gvisor"}}},
		{Name: "tun_default_rules", Value: settings{tun: config.TUN{Rules: config.Default().TUN.Rules}}},
		{Name: "tun_mtu_bounds", Value: settings{tun: config.TUN{MTU: 65535}}},
		{Name: "tun_name_with_slash", Value: settings{tun: config.TUN{Name: "a/b"}}, WantError: `tun.name "a/b" must not contain slashes nor start or end with whitespace`},
		{Name: "tun_name_with_space", Value: settings{tun: config.TUN{Name: " a"}}, WantError: `tun.name " a" must not contain slashes nor start or end with whitespace`},
		{Name: "tun_address_without_prefix", Value: settings{tun: config.TUN{Addresses: []string{"10.0.0.1"}}}, WantError: `tun.addresses[0] "10.0.0.1" must be an address with its prefix length, as 198.18.0.1/30`},
		{Name: "tun_two_ipv4_addresses", Value: settings{tun: config.TUN{Addresses: []string{"10.0.0.1/24", "fd00::1/64", "10.0.1.1/24"}}}, WantError: `tun.addresses[2] "10.0.1.1/24" is the second address of its family, one per family is allowed`},
		{Name: "tun_mtu_too_small", Value: settings{tun: config.TUN{MTU: 576}}, WantError: `tun.mtu 576 is out of range (1280-65535)`},
		{Name: "tun_mixed_stack_with_one_peered_family", Value: settings{tun: config.TUN{Stack: "mixed", Addresses: []string{"10.0.0.1/32", "fd00::1/126"}}}},
		{Name: "tun_system_stack_with_one_peered_family", Value: settings{tun: config.TUN{Stack: "system", Addresses: []string{"10.0.0.1/32", "fd00::1/126"}}}},
		{Name: "tun_mixed_stack_without_a_peer", Value: settings{tun: config.TUN{Stack: "mixed", Addresses: []string{"10.0.0.1/31", "fd00::1/128"}}}, WantError: `tun.stack "mixed" needs an address of a family ip keeps whose subnet holds another, as an IPv4 one of /30 or wider or an IPv6 one of /126 or wider; stack "gvisor" needs none`},
		{Name: "tun_system_stack_without_a_peer", Value: settings{tun: config.TUN{Stack: "system", Addresses: []string{"10.0.0.1/31", "fd00::1/128"}}}, WantError: `tun.stack "system" needs an address of a family ip keeps whose subnet holds another, as an IPv4 one of /30 or wider or an IPv6 one of /126 or wider; stack "gvisor" needs none`},
		{Name: "tun_mixed_stack_peered_in_the_disabled_family_only", Value: settings{ip: config.IP{IPv4: config.Switch{Enabled: new(false)}}, tun: config.TUN{Stack: "mixed", Addresses: []string{"10.0.0.1/30", "fd00::1/128"}}}, WantError: `tun.stack "mixed" needs an address of a family ip keeps whose subnet holds another, as an IPv4 one of /30 or wider or an IPv6 one of /126 or wider; stack "gvisor" needs none`},
		{Name: "tun_default_stack_without_a_peer", Value: settings{tun: config.TUN{Addresses: []string{"10.0.0.1/31", "fd00::1/128"}}}},
		{Name: "tun_gvisor_stack_without_a_peer", Value: settings{tun: config.TUN{Stack: "gvisor", Addresses: []string{"10.0.0.1/32", "fd00::1/128"}}}},
		{Name: "tun_mixed_stack_peered_in_the_kept_family", Value: settings{ip: config.IP{IPv4: config.Switch{Enabled: new(false)}}, tun: config.TUN{Stack: "mixed", Addresses: []string{"10.0.0.1/32", "fd00::1/64"}}}},
		{Name: "tun_addresses_of_the_disabled_family_only", Value: settings{ip: config.IP{IPv6: config.Switch{Enabled: new(false)}}, tun: config.TUN{Addresses: []string{"fd00::1/64"}}}, WantError: `tun.addresses has no IPv4 address, the one family left with ip.ipv6 off: the TUN would refuse every flow it captures`},
		{Name: "tun_addresses_of_ipv4_only_without_ipv4", Value: settings{ip: config.IP{IPv4: config.Switch{Enabled: new(false)}}, tun: config.TUN{Addresses: []string{"10.0.0.1/30"}}}, WantError: `tun.addresses has no IPv6 address, the one family left with ip.ipv4 off: the TUN would refuse every flow it captures`},
		{Name: "tun_addresses_with_one_of_the_kept_family", Value: settings{ip: config.IP{IPv6: config.Switch{Enabled: new(false)}}, tun: config.TUN{Addresses: []string{"10.0.0.1/30", "fd00::1/64"}}}},
		{Name: "tun_default_addresses_without_ipv6", Value: settings{ip: config.IP{IPv6: config.Switch{Enabled: new(false)}}, tun: config.TUN{Stack: "mixed"}}},
		{Name: "tun_gvisor_stack_without_a_peer", Value: settings{tun: config.TUN{Stack: "gvisor", Addresses: []string{"10.0.0.1/32"}}}},
		{Name: "tun_unknown_stack", Value: settings{tun: config.TUN{Stack: "lwip"}}, WantError: `tun.stack "lwip" is unknown (system, mixed or gvisor)`},
		{Name: "tun_bad_rule", Value: settings{tun: config.TUN{Rules: []string{"tcp->example..com"}}}, WantError: `tun.rules[0]: rule "tcp->example..com": destination "example..com" has an empty label`},
		{Name: "tun_unknown_set", Value: settings{tun: config.TUN{Rules: []string{"pass->@office", "tcp"}}}, WantError: `tun.rules[0] "pass->@office" names the set "office", which sets has not`},
		{Name: "tun_bad_set_network", Value: settings{tun: config.TUN{Sets: []config.NetworkSet{{Name: "office", Networks: []string{"lan"}}}}}, WantError: `tun.sets[office].networks[0] "lan" must be an IP or a CIDR`},
		{Name: "tun_set_twice", Value: settings{tun: config.TUN{Sets: []config.NetworkSet{{Name: "office", Networks: []string{"10.0.0.0/8"}}, {Name: "office", Networks: []string{"10.0.0.0/8"}}}}}, WantError: `tun.sets: the name "office" is given twice`},
		{Name: "tun_unreachable_rule", Value: settings{tun: config.TUN{Rules: []string{"tcp", "tcp->443"}}}, WantError: `tun.rules: rule 2 "tcp->443" is never reached, rule 1 "tcp" before it matches all of its traffic`},
		{Name: "tun_rules_capture_nothing", Value: settings{tun: config.TUN{Rules: []string{"pass->@no_proxy"}}}, WantError: `tun.rules: no rule captures or rejects any traffic`},
	})
}

// settings are a TUN and the families of the captured traffic, for the table of its checks.
type settings struct {
	ip  config.IP
	tun config.TUN
}

func (s settings) check() error { return Check(s.tun, "tun", s.ip) }
