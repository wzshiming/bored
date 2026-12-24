package sections

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
)

// TestValidateResolvers covers dns.resolvers, what names them, the default, the TUN, TPROXY and the ways among it, and
// what they name.
func TestValidateResolvers(t *testing.T) {
	office := []config.Way{{Name: "w"}}
	// of is a config of the way w and the resolver g.
	of := func(g config.Resolver) *config.Config {
		return &config.Config{Ways: office, DNS: config.DNS{Resolvers: []config.Resolver{testutil.Named("g", g)}}}
	}
	cloudflare := []string{"1.1.1.1"}
	withoutIPv6 := config.IP{IPv6: config.Switch{Enabled: new(false)}}
	hostsFile := func(download config.Download) []config.HostsFile {
		return []config.HostsFile{{File: "./hosts"}, {URL: "https://example.com/hosts", Download: download}}
	}
	runValidateCases(t, []validateCase{
		{
			name: "resolvers",
			conf: &config.Config{
				DNS: config.DNS{Default: "remote", Resolvers: []config.Resolver{
					{Name: "remote", Servers: []string{"tls://dns.google", "8.8.8.8"}, Idle: config.Duration(5 * time.Second)},
					{Name: "local", Servers: []string{"udp://192.168.1.1"}, Direct: true},
					{Name: "via", Servers: []string{"tcp://1.1.1.1"}, ForwardWay: "p"},
					// The name default is one like any other.
					{Name: "default", Servers: []string{"9.9.9.9"}},
				}},
				TUN: config.TUN{DNS: "local"},
				Ways: []config.Way{
					{Name: "p"}, {Name: "q", DNS: "remote"}, {Name: "d", DNS: "default"}, {Name: "l", DNS: "local"},
					// A way may resolve by a resolver whose queries it carries itself.
					{Name: "v", DNS: "via", Routes: []config.Route{{ForwardWay: "p"}}},
				},
			},
		},
		{name: "no_default", conf: of(config.Resolver{Servers: cloudflare})},
		{
			name:      "default_missing",
			conf:      &config.Config{DNS: config.DNS{Default: "x", Resolvers: []config.Resolver{{Name: "g", Servers: cloudflare}}}},
			wantError: `dns.default "x" is not one of dns.resolvers`,
		},
		// The ip settings are those of the TUN and TPROXY: a resolver they do not answer by asks a server of any family.
		{name: "server_of_a_disabled_family", conf: &config.Config{IP: withoutIPv6, DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g", Servers: []string{"[2606:4700::1111]"}}}}}},
		{
			name:      "without_name",
			conf:      &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{{Name: "", Servers: cloudflare}}}},
			wantError: `dns.resolvers: the name "" must not be empty, nor start or end with whitespace`,
		},
		{
			name:      "name_with_space",
			conf:      &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g ", Servers: cloudflare}}}},
			wantError: `dns.resolvers: the name "g " must not be empty, nor start or end with whitespace`,
		},
		{
			name:      "name_with_slash",
			conf:      &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{{Name: "a/b", Servers: cloudflare}}}},
			wantError: `dns.resolvers: the name "a/b" must not contain "/"`,
		},
		{name: "way", conf: of(config.Resolver{Servers: cloudflare, ForwardWay: "w"})},
		{
			name:      "way_and_direct",
			conf:      of(config.Resolver{Servers: cloudflare, ForwardWay: "w", Direct: true}),
			wantError: `dns.resolvers[g].forward_way and dns.resolvers[g].direct cannot both be set`,
		},
		{
			name:      "way_missing",
			conf:      of(config.Resolver{Servers: cloudflare, ForwardWay: "x"}),
			wantError: `dns.resolvers[g].forward_way "x" is not one of ways`,
		},
		{name: "of_the_captures", conf: &config.Config{TUN: config.TUN{DNS: "g"}, TPROXY: config.TPROXY{DNS: "g"}, IP: withoutIPv6, DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g", Servers: cloudflare}}}}},
		{name: "tun_dns_missing", conf: &config.Config{TUN: config.TUN{DNS: "g"}}, wantError: `tun.dns "g" is not one of dns.resolvers`},
		{name: "tproxy_dns_missing", conf: &config.Config{TPROXY: config.TPROXY{DNS: "g"}}, wantError: `tproxy.dns "g" is not one of dns.resolvers`},
		{
			// A resolver the captured queries are answered by keeps to the families of ip, as the default one does.
			name:      "of_tproxy_of_a_disabled_family",
			conf:      &config.Config{IP: withoutIPv6, TPROXY: config.TPROXY{DNS: "g"}, DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g", Servers: []string{"[2606:4700::1111]"}}}}},
			wantError: `dns.resolvers[g].servers[0] "[2606:4700::1111]" is an IPv6 address, the family ip.ipv6 leaves out`,
		},
		{
			name:      "of_the_tun_of_a_disabled_family",
			conf:      &config.Config{IP: withoutIPv6, TUN: config.TUN{DNS: "g"}, DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g", Servers: []string{"[2606:4700::1111]"}}}}},
			wantError: `dns.resolvers[g].servers[0] "[2606:4700::1111]" is an IPv6 address, the family ip.ipv6 leaves out`,
		},
		{name: "hosts", conf: of(config.Resolver{Servers: cloudflare, Hosts: map[string][]string{"*.lan": {"192.168.1.2", "fd00::2"}}, SystemHosts: true})},
		{
			name:      "hosts_invalid",
			conf:      of(config.Resolver{Servers: cloudflare, Hosts: map[string][]string{"nas.lan": {"192.168.1"}}}),
			wantError: `dns.resolvers[g].hosts["nas.lan"][0] "192.168.1" must be an IP address, as 192.0.2.1 or 2001:db8::1`,
		},
		{name: "hosts_files", conf: of(config.Resolver{Servers: cloudflare, HostsFiles: hostsFile(config.Download{Interval: config.Duration(12 * time.Hour), ForwardWay: "w"})})},
		{
			name:      "hosts_file_without_source",
			conf:      of(config.Resolver{Servers: cloudflare, HostsFiles: []config.HostsFile{{File: "./hosts"}, {}}}),
			wantError: "dns.resolvers[g].hosts_files[1] has neither file nor url",
		},
		{
			name:      "hosts_file_interval",
			conf:      of(config.Resolver{Servers: cloudflare, HostsFiles: hostsFile(config.Download{Interval: config.Duration(5 * time.Minute)})}),
			wantError: "dns.resolvers[g].hosts_files[1].download.interval 5m0s is shorter than 1h0m0s",
		},
		{
			name:      "hosts_file_download_way",
			conf:      of(config.Resolver{Servers: cloudflare, HostsFiles: hostsFile(config.Download{ForwardWay: "gone"})}),
			wantError: `dns.resolvers[g].hosts_files[1].download.forward_way "gone" is not one of ways`,
		},
		{
			name:      "way_dns_missing",
			conf:      &config.Config{Ways: []config.Way{{Name: "w", DNS: "g"}}},
			wantError: `ways[w].dns "g" is not one of dns.resolvers`,
		},
		{
			name:      "way_dns_without_servers",
			conf:      &config.Config{Ways: []config.Way{{Name: "w", DNS: "g"}}, DNS: config.DNS{Default: "g", Resolvers: []config.Resolver{{Name: "g"}}}},
			wantError: `ways[w].dns "g" names a resolver without servers, which asks the server each captured query was sent to: list servers in it`,
		},
	})
}
