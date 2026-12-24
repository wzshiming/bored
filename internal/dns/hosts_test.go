package dns

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
	"github.com/wzshiming/bored/internal/lib/checktest"
	"github.com/wzshiming/netflow/rule"
	"gopkg.in/yaml.v3"
)

// TestCheckHosts covers the hosts of a resolver.
func TestCheckHosts(t *testing.T) {
	checktest.Run(t, settings.check, []checktest.Case[settings]{
		{Name: "hosts", Value: settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", SystemHosts: true, Hosts: map[string][]string{
			"nas.lan":       {"192.168.1.2"},
			"example.com":   {"192.0.2.1", "2001:db8::1"},
			"*.dev.example": {"127.0.0.1"},
			"localhost":     {"::1"},
			"*":             {"0.0.0.0"},
		}}}}}},
		{
			Name:      "hosts_domain_invalid",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"Example.com": {"192.0.2.1"}}}}}},
			WantError: `dns.resolvers[d].hosts["Example.com"]: ` + rule.CheckDomain("Example.com").Error(),
		},
		{
			Name:      "hosts_domain_with_a_trailing_dot",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"example.com.": {"192.0.2.1"}}}}}},
			WantError: `dns.resolvers[d].hosts["example.com."]: ` + rule.CheckDomain("example.com.").Error(),
		},
		{
			Name:      "hosts_without_address",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"example.com": nil}}}}},
			WantError: `dns.resolvers[d].hosts["example.com"] has no address, give one or more, as 192.0.2.1`,
		},
		{
			Name:      "hosts_address_invalid",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"example.com": {"192.0.2.1", "192.0.2"}}}}}},
			WantError: `dns.resolvers[d].hosts["example.com"][1] "192.0.2" must be an IP address, as 192.0.2.1 or 2001:db8::1`,
		},
		{
			Name:      "hosts_address_of_a_zone",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"example.com": {"fe80::1%eth0"}}}}}},
			WantError: `dns.resolvers[d].hosts["example.com"][0] "fe80::1%eth0" must be an IP address, as 192.0.2.1 or 2001:db8::1`,
		},
		{
			Name:      "hosts_address_repeated",
			Value:     settings{dns: config.DNS{Resolvers: resolvers{{Name: "d", Hosts: map[string][]string{"example.com": {"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"}}}}}},
			WantError: `dns.resolvers[d].hosts["example.com"][2] "::ffff:192.0.2.1" repeats dns.resolvers[d].hosts["example.com"][0]`,
		},
	})
}

func TestHostAddressesYAML(t *testing.T) {
	var dns config.Resolver
	text := "hosts:\n  one.example: [192.0.2.1]\n  two.example: [192.0.2.2, '2001:db8::2']\n  none.example:\nsystem_hosts: true\n"
	if err := yaml.Unmarshal([]byte(text), &dns); err != nil {
		t.Fatal(err)
	}
	want := config.Resolver{SystemHosts: true, Hosts: map[string][]string{
		"one.example":  {"192.0.2.1"},
		"two.example":  {"192.0.2.2", "2001:db8::2"},
		"none.example": nil,
	}}
	if !reflect.DeepEqual(dns, want) {
		t.Fatalf("yaml.Unmarshal = %+v, want %+v", dns, want)
	}
	for _, bad := range []string{"{a: b}", "192.0.2.1"} {
		if err := yaml.Unmarshal([]byte("hosts:\n  bad.example: "+bad+"\n"), &dns); err == nil {
			t.Errorf("yaml.Unmarshal of %s as addresses succeeded", bad)
		}
	}

	// The addresses are written as a list, and the result reads back the same.
	delete(want.Hosts, "none.example")
	want.Name = "d"
	out, err := yaml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wantYAML = "name: d\nhosts:\n    one.example:\n        - 192.0.2.1\n    two.example:\n        - 192.0.2.2\n        - 2001:db8::2\nsystem_hosts: true\n"
	if string(out) != wantYAML {
		t.Errorf("yaml.Marshal = %q, want %q", out, wantYAML)
	}
	var back config.Resolver
	if err := yaml.Unmarshal(out, &back); err != nil || !reflect.DeepEqual(back, want) {
		t.Errorf("yaml.Unmarshal(yaml.Marshal) = %+v, %v, want %+v", back, err, want)
	}
}

func TestHostAddressesJSON(t *testing.T) {
	var dns config.Resolver
	if err := json.Unmarshal([]byte(`{"hosts":{"one.example":["192.0.2.1"],"two.example":["192.0.2.2","2001:db8::2"],"none.example":null},"system_hosts":true}`), &dns); err != nil {
		t.Fatal(err)
	}
	want := config.Resolver{SystemHosts: true, Hosts: map[string][]string{
		"one.example":  {"192.0.2.1"},
		"two.example":  {"192.0.2.2", "2001:db8::2"},
		"none.example": nil,
	}}
	if !reflect.DeepEqual(dns, want) {
		t.Fatalf("json.Unmarshal = %+v, want %+v", dns, want)
	}
	for _, bad := range []string{`1`, `"192.0.2.1"`} {
		if err := json.Unmarshal([]byte(`{"hosts":{"bad.example":`+bad+`}}`), &dns); err == nil {
			t.Errorf("json.Unmarshal of %s as addresses succeeded", bad)
		}
	}
	out, err := json.Marshal(config.Resolver{Name: "d", Servers: []string{"1.1.1.1"}, Hosts: map[string][]string{"one.example": {"192.0.2.1"}}})
	if err != nil || string(out) != `{"name":"d","servers":["1.1.1.1"],"hosts":{"one.example":["192.0.2.1"]}}` {
		t.Errorf("json.Marshal = %s, %v", out, err)
	}
}

func TestHostEntries(t *testing.T) {
	dns := config.Resolver{Hosts: map[string][]string{
		"b.example":   {"192.0.2.2", "2001:db8::2"},
		"a.example":   {"192.0.2.1"},
		"*.a.example": {"192.0.2.3"},
	}}
	want := []hosts.Entry{
		{Domain: "*.a.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.3")}},
		{Domain: "a.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
		{Domain: "b.example", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")}},
	}
	if got := HostEntries(dns); !slices.EqualFunc(got, want, func(a, b hosts.Entry) bool {
		return a.Domain == b.Domain && slices.Equal(a.Addresses, b.Addresses)
	}) {
		t.Errorf("HostEntries = %+v, want %+v", got, want)
	}
	if got := HostEntries((config.Resolver{})); len(got) != 0 {
		t.Errorf("HostEntries of no hosts = %+v", got)
	}
}
