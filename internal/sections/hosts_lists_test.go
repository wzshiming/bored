package sections

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
)

// The hosts files of the resolvers are those of package lists, by the name of the resolver, of those that have any.
func TestHostsLists(t *testing.T) {
	dir := t.TempDir()
	conf := &config.Config{DNS: config.DNS{Resolvers: []config.Resolver{
		{Name: "a", HostsFiles: []config.HostsFile{{File: "./hosts"}, {URL: "https://example.com/hosts", Download: config.Download{Interval: config.Duration(2 * time.Hour), ForwardWay: "w"}}}},
		{Name: "b"},
		{Name: "broken", HostsFiles: []config.HostsFile{{}}},
	}}}
	got := HostsLists(conf, dir)
	want := map[string]lists.List{"a": {Sources: []lists.Source{
		{File: filepath.Join(dir, "hosts")},
		{File: value.CacheFile(dns.HostsCacheDir(dir), "https://example.com/hosts"), Downloaded: true},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("HostsLists = %+v, want %+v", got, want)
	}
	if got, want := dns.HostsCacheDir(dir), filepath.Join(dir, "cache", "hosts"); got != want {
		t.Fatalf("HostsCacheDir = %q, want %q", got, want)
	}
}
