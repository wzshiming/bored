package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/wzshiming/bored/config"
)

// A resolver with hosts files answers by them after its own hosts, as the files are read.
func TestHostsFilesOfAResolver(test *testing.T) {
	dir := test.TempDir()
	file := filepath.Join(dir, "hosts")
	if err := os.WriteFile(file, []byte("10.0.0.9 nas.lan tv.lan\n"), 0o600); err != nil {
		test.Fatal(err)
	}
	a := New(dir)
	defer a.Stop()
	conf := &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{
		{Name: "lan", Hosts: map[string][]string{"nas.lan": {"10.0.0.3"}}, HostsFiles: []config.HostsFile{{File: file}}},
		{Name: "plain"},
	}}}
	a.hosts.Set(conf.DNS, a.hostsFiles.Hosts)
	a.configureLists(conf)
	source := a.hosts.Of("lan")()
	for domain, want := range map[string]string{"nas.lan": "10.0.0.3", "tv.lan": "10.0.0.9"} {
		if addrs, _ := source.Lookup(domain); !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr(want)}) {
			test.Errorf("%s = %v, want %s", domain, addrs, want)
		}
	}
	if source := a.hosts.Of("plain")(); source != nil {
		test.Errorf("the hosts of a resolver without any = %v, want nil", source)
	}
	if statuses := a.hostsFileStatuses(); len(statuses) != 1 || statuses[0].Name != "lan" || statuses[0].Entries != 2 {
		test.Errorf("hostsFileStatuses = %+v, want the two domains of lan", statuses)
	}
}
