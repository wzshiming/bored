package sections

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/sshconfig"
)

// validateCase is a config and the error Validate returns for it, none when wantError is empty.
type validateCase struct {
	name      string
	conf      *config.Config
	wantError string
}

// runValidateCases runs Validate on each case as a subtest.
func runValidateCases(t *testing.T, tests []validateCase) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := Validate(test.conf)
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
			} else if err == nil || err.Error() != test.wantError {
				t.Fatalf("Validate() = %v, want %q", err, test.wantError)
			}
		})
	}
}

// TestValidate covers the checks of the config as a whole.
func TestValidate(t *testing.T) {
	runValidateCases(t, []validateCase{
		{
			name: "empty",
			conf: &config.Config{},
		},
		{
			name:      "nil_config",
			wantError: "config is nil",
		},
	})
}

// writeFile writes content to file.
func writeFile(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// defaultDNS is the DNS of one resolver, d, the default, of servers.
func defaultDNS(servers ...string) config.DNS {
	return config.DNS{Default: "d", Resolvers: []config.Resolver{{Name: "d", Servers: servers}}}
}

// A format with options, as those of the files that hold many lists: the config passes them on without knowing them.
func init() {
	lists.RegisterFormat(lists.Format{Name: "test_tagged", Options: []string{"tag", "attr"}, New: func(options lists.Options) (lists.Decoder, error) {
		if tag, err := options.One("tag"); err != nil || tag == "" {
			return nil, errors.Join(err, errors.New("option tag is required"))
		}
		return func(io.Reader, *lists.Builder) error { return nil }, nil
	}})
}

// TestValidateSections has each section checked under its own name.
func TestValidateSections(t *testing.T) {
	runValidateCases(t, []validateCase{
		{name: "servers", conf: &config.Config{Servers: []config.Server{{Name: "a", URLs: nil}}}, wantError: "servers[a].urls has no proxy URL and names no server"},
		{name: "lists", conf: &config.Config{Lists: []config.List{{Name: "ads"}}}, wantError: "lists[ads]: has neither entries nor sources"},
		{name: "routes", conf: &config.Config{Ways: []config.Way{{Name: "w", Routes: []config.Route{{Action: "drop"}}}}}, wantError: `ways[w].routes[0].action "drop" is unknown`},
		{name: "udp", conf: &config.Config{UDP: config.UDP{Mode: "x"}}, wantError: `udp.mode "x" is unknown`},
		{name: "udp_block_with_a_forward", conf: &config.Config{UDP: config.UDP{Mode: "block"}, Forwards: []config.Forward{{Name: "c", Listen: "127.0.0.1:15432", Forward: "127.0.0.1:5432"}}}},
		{name: "ip", conf: &config.Config{IP: config.IP{IPv4: config.Switch{Enabled: new(false)}, IPv6: config.Switch{Enabled: new(false)}}}, wantError: "ip.ipv4.enabled and ip.ipv6.enabled cannot both be false: no address would be left"},
		{name: "ip_disable_ipv6_with_a_dns_server", conf: &config.Config{DNS: defaultDNS("tcp://1.1.1.1:53"), IP: config.IP{IPv6: config.Switch{Enabled: new(false)}}}},
		{name: "fake_ip", conf: &config.Config{DNS: config.DNS{FakeIP: config.FakeIP{Ranges: []string{"198.19.0.0"}}}}, wantError: `dns.fake_ip.ranges[0] "198.19.0.0" must be a network, as 198.19.0.0/16`},
		{name: "tun", conf: &config.Config{TUN: config.TUN{MTU: 576}}, wantError: "tun.mtu 576 is out of range (1280-65535)"},
		{name: "tun_of_the_disabled_family", conf: &config.Config{IP: config.IP{IPv6: config.Switch{Enabled: new(false)}}, TUN: config.TUN{Addresses: []string{"fd00::1/64"}}}, wantError: "tun.addresses has no IPv4 address, the one family left with ip.ipv6 off: the TUN would refuse every flow it captures"},
		{name: "tproxy", conf: &config.Config{TPROXY: config.TPROXY{Backend: "nft"}}, wantError: `tproxy.backend "nft" is unknown`},
		{name: "proxy", conf: &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1080", Password: "secret"}}}, wantError: "proxies[a].password is set but username is empty"},
		{name: "forward", conf: &config.Config{Forwards: []config.Forward{{Name: "db", Listen: "127.0.0.1:15432"}}}, wantError: "forwards[db].forward is not set"},
	})
}

// TestValidateNames covers the names of the proxies and the forwards, the ways they go out by, and the servers named.
func TestValidateNames(t *testing.T) {
	named := func(name string) *config.Config {
		return &config.Config{Proxies: []config.Proxy{{Name: name, Listen: "127.0.0.1:1080"}}}
	}
	office := []config.Way{{Name: "w"}}
	through := []config.Way{{Name: "w", Hops: []config.Hop{{"a", "d"}}}}
	runValidateCases(t, []validateCase{
		{name: "empty_name", conf: named(""), wantError: `proxies: the name "" must not be empty, nor start or end with whitespace`},
		{name: "whitespace_name", conf: named(" \t\n"), wantError: `proxies: the name " \t\n" must not be empty, nor start or end with whitespace`},
		{name: "space_in_name", conf: named("home office")},
		{name: "slash_in_name", conf: named("a/b"), wantError: `proxies: the name "a/b" must not contain "/"`},
		{name: "name_of_the_tun", conf: named("tun"), wantError: `proxies: the name "tun" is that of the section tun`},
		{name: "name_of_tproxy", conf: named("tproxy"), wantError: `proxies: the name "tproxy" is that of the section tproxy`},
		{name: "disabled_name", conf: &config.Config{Proxies: []config.Proxy{{Name: "", Enabled: new(false), Listen: "127.0.0.1:1"}}}, wantError: `proxies: the name "" must not be empty, nor start or end with whitespace`},
		{name: "way", conf: &config.Config{Ways: office, Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1080", ForwardWay: "w"}}}},
		{name: "way_missing", conf: &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1080", ForwardWay: "w"}}}, wantError: `proxies[a].forward_way "w" is not one of ways`},
		{name: "name_twice", conf: &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1"}, {Name: "b", Listen: "127.0.0.1:2"}, {Name: "a", Listen: "127.0.0.1:3"}}}, wantError: `proxies: the name "a" is given twice`},
		{name: "forward_name_twice", conf: &config.Config{Forwards: []config.Forward{{Name: "a", Listen: "127.0.0.1:1", Forward: "127.0.0.1:80"}, {Name: "a", Listen: "127.0.0.1:2", Forward: "127.0.0.1:80"}}}, wantError: `forwards: the name "a" is given twice`},
		{name: "way_name_twice", conf: &config.Config{Ways: []config.Way{{Name: "a"}, {Name: "a"}}}, wantError: `ways: the name "a" is given twice`},
		{name: "resolver_name_twice", conf: &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{{Name: "a"}, {Name: "a"}}}}, wantError: `dns.resolvers: the name "a" is given twice`},
		{name: "list_name_twice", conf: &config.Config{Lists: []config.List{{Name: "a", Entries: []string{"a.example"}}, {Name: "a", Entries: []string{"b.example"}}}}, wantError: `lists: the name "a" is given twice`},
		{name: "forward_empty_name", conf: &config.Config{Forwards: []config.Forward{{Name: ""}}}, wantError: `forwards: the name "" must not be empty, nor start or end with whitespace`},
		{name: "forward_name_of_the_tun", conf: &config.Config{Forwards: []config.Forward{{Name: "tun", Listen: "127.0.0.1:1", Forward: "127.0.0.1:2"}}}, wantError: `forwards: the name "tun" is that of the section tun`},
		{
			name:      "forward_name_of_a_proxy",
			conf:      &config.Config{Proxies: []config.Proxy{{Name: "a", Listen: "127.0.0.1:1", Enabled: new(false)}}, Forwards: []config.Forward{{Name: "a", Listen: "127.0.0.1:2", Forward: "127.0.0.1:3"}}},
			wantError: "forwards[a] has the name of a proxy: a forward and a proxy take different ones",
		},
		{name: "forward_way", conf: &config.Config{Ways: office, Forwards: []config.Forward{{Name: "db", Listen: "127.0.0.1:15432", Forward: "10.0.0.5:5432", ForwardWay: "w"}}}},
		{name: "forward_way_missing", conf: &config.Config{Ways: office, Forwards: []config.Forward{{Name: "db", Listen: "127.0.0.1:15432", Forward: "10.0.0.5:5432", ForwardWay: "x"}}}, wantError: `forwards[db].forward_way "x" is not one of ways`},
		{name: "server_unknown", conf: &config.Config{Ways: []config.Way{{Name: "w", Hops: []config.Hop{{"hk"}}}}}, wantError: `ways[w].hops[0]: "hk" is neither a proxy URL (e.g. socks5://host:1080) nor one of servers`},
		// A server named by two that one names is no loop.
		{name: "server_diamond", conf: &config.Config{Servers: []config.Server{{Name: "a", URLs: config.Hop{"b", "c"}}, {Name: "b", URLs: config.Hop{"d"}}, {Name: "c", URLs: config.Hop{"d"}}, {Name: "d", URLs: config.Hop{"socks5://d:1"}}}, Ways: through}},
	})
}

// TestValidateFakeIP covers the fake addresses beside the resolvers and the TUN, whose subnets they stay out of.
func TestValidateFakeIP(t *testing.T) {
	fake := func(f config.FakeIP) *config.Config { return &config.Config{DNS: config.DNS{FakeIP: f}} }
	withServers := defaultDNS("tls://dns.google")
	withServers.FakeIP.Enabled = true
	overDefault := fake(config.FakeIP{Enabled: true})
	overDefault.TUN.Addresses = []string{"198.19.0.1/24"}
	runValidateCases(t, []validateCase{
		{name: "default", conf: fake(config.FakeIP{Enabled: true})},
		{name: "with_servers", conf: &config.Config{DNS: withServers}},
		{
			name:      "range_over_the_tun",
			conf:      fake(config.FakeIP{Enabled: true, Ranges: []string{"198.18.0.0/15"}}),
			wantError: `dns.fake_ip.ranges 198.18.0.0/15 overlaps the subnet of the TUN address 198.18.0.1/30: the TUN would keep its addresses for itself`,
		},
		{
			name:      "default_range_over_the_tun",
			conf:      overDefault,
			wantError: `the default range 198.19.0.0/16 of dns.fake_ip.ranges overlaps the subnet of the TUN address 198.19.0.1/24: the TUN would keep its addresses for itself`,
		},
		// Off, the ranges are not used, so they may overlap the TUN's subnet.
		{name: "off_over_the_tun", conf: fake(config.FakeIP{Ranges: []string{"198.18.0.0/15"}})},
	})
}

// One of servers takes the place of the one of the SSH config of the same name, and the hops and other servers name the
// others.
func TestSSHServers(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ssh_config")
	writeFile(t, file, "Host jump lab\n    User alice\n    IdentityFile /nowhere/key\nHost web-1\n    HostName 10.0.0.5\n    User deploy\n    IdentityFile /nowhere/key\n")
	loaded, err := sshconfig.Load(config.SSHConfig{Enabled: true, File: file})
	if err != nil {
		t.Fatal(err)
	}
	conf := config.Config{
		SSHConfig: config.SSHConfig{Enabled: true, File: file},
		Servers:   []config.Server{{Name: "lab", URLs: config.Hop{"socks5://lab:1080"}}, {Name: "both", URLs: config.Hop{"jump", "lab"}}},
		Ways:      []config.Way{{Name: "w", Hops: []config.Hop{{"both"}, {"web-1"}}}},
	}
	// Checking it leaves it as it is.
	if err := Validate(&conf); err != nil || len(conf.Servers) != 2 {
		t.Fatalf("Validate() = %v, with the servers %+v", err, conf.Servers)
	}
	if err := Resolve(&conf); err != nil {
		t.Fatal(err)
	}
	if got, want := value.Names(conf.Servers), []string{"lab", "both", "jump", "web-1"}; !slices.Equal(got, want) {
		t.Errorf("servers = %q, want %q", got, want)
	}
	// The routes from elsewhere name them too.
	if _, err := ResolveRoutes(&conf, []config.Route{{Hops: []config.Hop{{"jump"}}}}); err != nil {
		t.Error(err)
	}
	if got, want := value.Get(conf.Ways, "w").Hops, []config.Hop{{value.Get(loaded, "jump").URLs[0], "socks5://lab:1080"}, value.Get(loaded, "web-1").URLs}; !reflect.DeepEqual(got, want) {
		t.Errorf("hops = %v, want %v", got, want)
	}
	if err := Validate(&config.Config{SSHConfig: config.SSHConfig{Enabled: true, File: "nope"}}); err == nil {
		t.Error("Validate() with a missing file named succeeded")
	}
}
