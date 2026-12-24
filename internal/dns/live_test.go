package dns

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/hosts"
)

// noFiles are the hosts files of resolvers without any.
func noFiles(string) hosts.Source { return nil }

func TestHostsOf(test *testing.T) {
	system := systemHosts()
	if sources := hostsOf(config.Resolver{}, nil, system); len(sources) != 0 {
		test.Errorf("hostsOf without hosts = %v, want none", sources)
	}
	sources := hostsOf(config.Resolver{SystemHosts: true, Hosts: map[string][]string{"nas.lan": {"10.0.0.2", "fd00::2"}}}, nil, system)
	if len(sources) != 2 {
		test.Fatalf("hostsOf = %d sources, want the table of the hosts and the hosts file of the system", len(sources))
	}
	if addrs, _ := sources.Lookup("nas.lan"); !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fd00::2")}) {
		test.Errorf("Lookup(nas.lan) = %v, want those of the hosts", addrs)
	}
	if file, ok := sources[1].(*hosts.File); !ok || file != system() {
		test.Errorf("the second source = %#v, want the hosts file of the system", sources[1])
	}
	want, _ := hosts.NewFile(hosts.SystemPath(), nil).Lookup("localhost")
	if got, _ := sources[1].Lookup("localhost"); !slices.Equal(got, want) {
		test.Errorf("the second source maps localhost to %v, the hosts file of the system to %v", got, want)
	}
	// The hosts file of the system alone, the one every resolver of a reload shares.
	alone := hostsOf(config.Resolver{SystemHosts: true}, nil, system)
	if len(alone) != 1 || alone[0] != sources[1] {
		test.Errorf("hostsOf with system_hosts alone = %v, want the one hosts file of the system", alone)
	}
}

// A resolver with hosts files answers by them after its own hosts, as the files are read.
func TestLiveHostsOfHostsFiles(test *testing.T) {
	var files hosts.Sources
	var live LiveHosts
	live.Set(config.DNS{Resolvers: []config.Resolver{
		{Name: "lan", Hosts: map[string][]string{"nas.lan": {"10.0.0.3"}}, HostsFiles: []config.HostsFile{{File: "hosts"}}},
		{Name: "plain"},
	}}, func(name string) hosts.Source {
		if name != "lan" {
			return nil
		}
		return &files
	})
	source := live.Of("lan")()
	if addrs, ok := source.Lookup("tv.lan"); ok {
		test.Errorf("tv.lan = %v before the file is read", addrs)
	}
	table, err := hosts.Parse(strings.NewReader("10.0.0.9 nas.lan tv.lan\n"))
	if err != nil {
		test.Fatal(err)
	}
	files = hosts.Sources{table}
	for domain, want := range map[string]string{"nas.lan": "10.0.0.3", "tv.lan": "10.0.0.9"} {
		if addrs, _ := source.Lookup(domain); !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr(want)}) {
			test.Errorf("%s = %v, want %s", domain, addrs, want)
		}
	}
	if source := live.Of("plain")(); source != nil {
		test.Errorf("the hosts of a resolver without any = %v, want nil", source)
	}
}

// Each resolver answers by its own hosts, the default one as the others, and follows a change of them.
func TestLiveHostsByResolver(test *testing.T) {
	var live LiveHosts
	defaults, lan, gone := live.Of("default"), live.Of("lan"), live.Of("gone")
	if source := defaults(); source != nil {
		test.Errorf("the hosts of the default resolver before Set = %v, want nil", source)
	}
	lookup := func(hosts func() hosts.Source, domain string) []netip.Addr {
		source := hosts()
		if source == nil {
			return nil
		}
		addrs, _ := source.Lookup(domain)
		return addrs
	}
	live.Set(config.DNS{Default: "default", Resolvers: []config.Resolver{
		{Name: "default", Hosts: map[string][]string{"nas.lan": {"10.0.0.2"}}},
		{Name: "lan", Hosts: map[string][]string{"nas.lan": {"10.0.0.3"}, "tv.lan": {"10.0.0.4"}}},
	}}, noFiles)
	if got := lookup(defaults, "nas.lan"); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.2")}) {
		test.Errorf("the default resolver maps nas.lan to %v, want 10.0.0.2", got)
	}
	if got := lookup(lan, "nas.lan"); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.3")}) {
		test.Errorf("the resolver lan maps nas.lan to %v, want 10.0.0.3", got)
	}
	if got := lookup(defaults, "tv.lan"); got != nil {
		test.Errorf("the default resolver maps tv.lan, of lan alone, to %v", got)
	}
	if source := gone(); source != nil {
		test.Errorf("the hosts of a resolver the config has not = %v, want nil", source)
	}
	live.Set(config.DNS{}, noFiles)
	if source := lan(); source != nil {
		test.Errorf("the hosts of lan once it is gone = %v, want nil", source)
	}
}
