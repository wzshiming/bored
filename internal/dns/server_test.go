package dns

import (
	"slices"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
)

func TestParseServer(t *testing.T) {
	for _, test := range []struct {
		server    string
		want      Server
		wantError string
	}{
		{server: "1.1.1.1:53", want: Server{Address: "1.1.1.1:53", Protocol: "udp"}},
		{server: "[2606:4700::1111]:53", want: Server{Address: "[2606:4700::1111]:53", Protocol: "udp"}},
		{server: "dns.example:5353", wantError: "is a UDP server, whose host must be an IP: ask a name over tcp:// or tls://"},
		{server: "udp://1.1.1.1", want: Server{Address: "1.1.1.1:53", Protocol: "udp"}},
		{server: "udp://[2606:4700::1111]:5353", want: Server{Address: "[2606:4700::1111]:5353", Protocol: "udp"}},
		{server: "udp://dns.example", wantError: "is a UDP server, whose host must be an IP: ask a name over tcp:// or tls://"},
		{server: "tcp://1.1.1.1", want: Server{Address: "1.1.1.1:53", Protocol: "tcp"}},
		{server: "tcp://[2606:4700::1111]", want: Server{Address: "[2606:4700::1111]:53", Protocol: "tcp"}},
		{server: "tcp://dns.example:5353", want: Server{Address: "dns.example:5353", Protocol: "tcp"}},
		{server: "tls://dns.google", want: Server{Address: "dns.google:853", Protocol: "tls"}},
		{server: "tls://1.1.1.1:8853", want: Server{Address: "1.1.1.1:8853", Protocol: "tls"}},
		{server: "tls://[2606:4700::1111]?sni=one.one.one.one", want: Server{Address: "[2606:4700::1111]:853", Protocol: "tls", ServerName: "one.one.one.one"}},
		{server: "udp://1.1.1.1?sni=x", wantError: `has an unknown parameter "sni"`},
		{server: "1.1.1.1", want: Server{Address: "1.1.1.1:53", Protocol: "udp"}},
		{server: "[2606:4700::1111]", want: Server{Address: "[2606:4700::1111]:53", Protocol: "udp"}},
		{server: "dns.example", wantError: "is a UDP server, whose host must be an IP: ask a name over tcp:// or tls://"},
		{server: "2606:4700::1111", wantError: "must be host or host:port"},
		{server: "1.1.1.1:", wantError: "port must be a number from 1 to 65535"},
		{server: "tcp://", wantError: "must be host or host:port"},
		{server: "tls://2606:4700::1111", wantError: "must be host or host:port"},
		{server: "tls://[1.1.1.1]", wantError: "must be host or host:port"},
		{server: "tls://[::1", wantError: "must be host or host:port"},
		{server: "tls://dns.google:", wantError: "port must be a number from 1 to 65535"},
		{server: "tls://dns.google:0", wantError: "port must be a number from 1 to 65535"},
		{server: "tls://dns.google/dns-query", wantError: "must be tls://host[:port]"},
		{server: "tls://user@dns.google", wantError: "must be tls://host[:port]"},
		{server: "tls://dns.google?sni=", wantError: "must give sni one name"},
		{server: "tls://dns.google?sni=a&sni=b", wantError: "must give sni one name"},
		{server: "tls://dns.google?insecure=1", wantError: `has an unknown parameter "insecure"`},
		{server: "tcp://dns.google?sni=dns.google", wantError: `has an unknown parameter "sni"`},
		{server: "quic://1.1.1.1", wantError: `scheme "quic" is unknown, use udp://, tcp:// or tls://`},
		{server: "tls://dns.google ", wantError: "must not start or end with whitespace"},
	} {
		t.Run(test.server, func(t *testing.T) {
			got, err := ParseServer(test.server)
			if test.wantError != "" {
				if err == nil || err.Error() != test.wantError {
					t.Fatalf("ParseServer(%q) = %+v, %v; want the error %q", test.server, got, err, test.wantError)
				}
				return
			}
			if err != nil || got != test.want {
				t.Fatalf("ParseServer(%q) = %+v, %v; want %+v", test.server, got, err, test.want)
			}
		})
	}
}

func TestParsedServers(t *testing.T) {
	for _, test := range []struct {
		resolver config.Resolver
		want     []Server
	}{
		{resolver: config.Resolver{}, want: []Server{}},
		{resolver: config.Resolver{Servers: []string{"tcp://dns.example:53"}}, want: []Server{{Address: "dns.example:53", Protocol: "tcp"}}},
		{resolver: config.Resolver{Servers: []string{"1.1.1.1:53", "tls://dns.google"}}, want: []Server{{Address: "1.1.1.1:53", Protocol: "udp"}, {Address: "dns.google:853", Protocol: "tls"}}},
	} {
		if got := ParsedServers(test.resolver); !slices.Equal(got, test.want) {
			t.Errorf("%+v.ParsedServers() = %+v, want %+v", test.resolver, got, test.want)
		}
	}
}

// TestCheckServers covers the servers of a resolver, as the default one, which the TUN and TPROXY answer by, holds
// them.
func TestCheckServers(t *testing.T) {
	checktest.Run(t, settings.check, []checktest.Case[settings]{
		{Name: "dns_servers", Value: settings{dns: defaultDNS("1.1.1.1:53", "udp://[2606:4700::1111]", "tcp://8.8.8.8", "tcp://dns.example", "tls://dns.google", "tls://[2606:4700::1111]:853?sni=one.one.one.one")}},
		// A resolver without servers asks the server each captured query was sent to.
		{Name: "dns_without_servers", Value: settings{dns: config.DNS{Default: "d", Resolvers: resolvers{{Name: "d", Idle: config.Duration(30 * time.Second)}}}}},
		// The servers keep the same protocol and address: those of udp:// and of host[:port] are one, those of tcp://
		// another.
		{Name: "dns_servers_of_another_protocol", Value: settings{dns: defaultDNS("8.8.8.8:53", "tcp://8.8.8.8")}},
		{Name: "dns_tls_server_of_a_name_without_ipv6", Value: settings{ip: config.IP{IPv6: config.Switch{Enabled: new(false)}}, dns: defaultDNS("tls://dns.google")}},
		{
			Name:      "dns_server_of_the_disabled_family",
			Value:     settings{ip: config.IP{IPv6: config.Switch{Enabled: new(false)}}, dns: defaultDNS("tcp://[2606:4700::1111]:53")},
			WantError: `dns.resolvers[d].servers[0] "tcp://[2606:4700::1111]:53" is an IPv6 address, the family ip.ipv6 leaves out`,
		},
		{
			Name:      "dns_mapped_server_without_ipv4",
			Value:     settings{ip: config.IP{IPv4: config.Switch{Enabled: new(false)}}, dns: defaultDNS("[::ffff:1.1.1.1]:53")},
			WantError: `dns.resolvers[d].servers[0] "[::ffff:1.1.1.1]:53" is an IPv4 address, the family ip.ipv4 leaves out`,
		},
		{
			Name:      "dns_servers_repeated",
			Value:     settings{dns: defaultDNS("tls://1.1.1.1", "8.8.8.8:53", "tls://1.1.1.1:853")},
			WantError: `dns.resolvers[d].servers[2] "tls://1.1.1.1:853" repeats dns.resolvers[d].servers[0]`,
		},
		{
			Name:      "dns_servers_repeated_as_udp",
			Value:     settings{dns: defaultDNS("8.8.8.8:53", "udp://8.8.8.8")},
			WantError: `dns.resolvers[d].servers[1] "udp://8.8.8.8" repeats dns.resolvers[d].servers[0]`,
		},
		{
			Name:      "dns_servers_repeated_without_the_port",
			Value:     settings{dns: defaultDNS("8.8.8.8:53", "8.8.8.8")},
			WantError: `dns.resolvers[d].servers[1] "8.8.8.8" repeats dns.resolvers[d].servers[0]`,
		},
		{
			Name:      "dns_servers_unknown_scheme",
			Value:     settings{dns: defaultDNS("8.8.8.8:53", "https://dns.google/dns-query")},
			WantError: `dns.resolvers[d].servers[1] "https://dns.google/dns-query" scheme "https" is unknown, use udp://, tcp:// or tls://`,
		},
		{
			Name:      "dns_servers_of_the_disabled_family",
			Value:     settings{ip: config.IP{IPv4: config.Switch{Enabled: new(false)}}, dns: defaultDNS("tls://1.1.1.1")},
			WantError: `dns.resolvers[d].servers[0] "tls://1.1.1.1" is an IPv4 address, the family ip.ipv4 leaves out`,
		},
		{
			Name:      "dns_udp_server_of_a_name",
			Value:     settings{dns: defaultDNS("dns.example:53")},
			WantError: `dns.resolvers[d].servers[0] "dns.example:53" is a UDP server, whose host must be an IP: ask a name over tcp:// or tls://`,
		},
		{
			Name:      "dns_server_port_zero",
			Value:     settings{dns: defaultDNS("tcp://1.1.1.1:0")},
			WantError: `dns.resolvers[d].servers[0] "tcp://1.1.1.1:0" port must be a number from 1 to 65535`,
		},
		{
			Name:      "dns_server_leading_space",
			Value:     settings{dns: defaultDNS(" 1.1.1.1:53")},
			WantError: `dns.resolvers[d].servers[0] " 1.1.1.1:53" must not start or end with whitespace`,
		},
	})
}
