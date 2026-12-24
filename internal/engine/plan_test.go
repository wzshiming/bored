package engine

import (
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/noproxy"
	"github.com/wzshiming/bored/internal/ways/route"
)

// The URLs of the lists and of the hosts files, and those alone, are downloaded where the runtime reads them, by the
// way and as often as they or download at the top tell.
func TestPlanOf(t *testing.T) {
	const dir = "/conf"
	conf := &config.Config{
		Download: config.Download{ForwardWay: "top", Interval: config.Duration(12 * time.Hour)},
		Lists: []config.List{{Name: "l", Sources: []config.Source{
			{URL: "https://x.example/shared"},
			{File: "./file"},
			{URL: "https://x.example/own", Download: config.Download{ForwardWay: "own", Interval: config.Duration(48 * time.Hour)}},
			{URL: "https://x.example/direct", Download: config.Download{Direct: true}},
			{URL: "https://x.example/own", Download: config.Download{Interval: config.Duration(2 * time.Hour)}},
		}}},
		DNS:     config.DNS{Resolvers: []config.Resolver{{Name: "r", HostsFiles: []config.HostsFile{{File: "./hosts"}, {URL: "https://x.example/shared"}}}}},
		NoProxy: config.NoProxy{FromFile: []string{"https://x.example/no_proxy", "./no_proxy"}},
		GeoIP:   config.GeoIP{Download: config.Download{Direct: true, Interval: config.Duration(72 * time.Hour)}},
	}
	plan := planOf(conf, dir)
	list := func(name string) string {
		return value.CacheFile(lists.CacheDir(dir), "https://x.example/"+name)
	}
	hosts := value.CacheFile(dns.HostsCacheDir(dir), "https://x.example/shared")
	want := map[string][]value.Target{
		"list/l": {
			{File: list("shared"), Way: "top", Interval: 12 * time.Hour},
			{},
			{File: list("own"), Way: "own", Interval: 48 * time.Hour},
			{File: list("direct"), Interval: 12 * time.Hour},
			{File: list("own"), Way: "top", Interval: 2 * time.Hour},
		},
		"hosts/r":  {{}, {File: hosts, Way: "top", Interval: 12 * time.Hour}},
		"no_proxy": {{File: value.CacheFile(noproxy.CacheDir(dir), "https://x.example/no_proxy"), Interval: 12 * time.Hour}},
	}
	if len(plan.Groups) != len(want) {
		t.Fatalf("groups = %+v", plan.Groups)
	}
	for name, want := range want {
		got := plan.Groups[name]
		if len(got) != len(want) {
			t.Fatalf("targets of %s = %+v, want %+v", name, got, want)
		}
		for i, want := range want {
			if got := got[i]; got.File != want.File || got.Way != want.Way || got.Interval != want.Interval {
				t.Errorf("target %d of %s = %+v, want %+v", i, name, got, want)
			}
		}
	}
	databases := plan.OnDemand["geoip"].Targets()
	if len(databases) == 0 {
		t.Fatal("no database is downloaded")
	}
	for _, target := range databases {
		if target.Way != "" || target.Interval != 72*time.Hour {
			t.Errorf("target of a database = %+v", target)
		}
	}
}

func TestPlanLocates(t *testing.T) {
	kind := func(kind, matched string) config.Match {
		return config.Match{Kinds: map[string][]string{kind: {matched}}}
	}
	for name, test := range map[string]struct {
		routes []config.Route
		want   bool
	}{
		"none":    {nil, false},
		"domain":  {[]config.Route{{Match: kind(route.KindDomain, "a.example")}}, false},
		"private": {[]config.Route{{Match: kind(route.KindGeoIP, route.Private)}}, false},
		"country": {[]config.Route{{Match: kind(route.KindGeoIP, "cn")}}, true},
		"nested":  {[]config.Route{{Routes: []config.Route{{Match: config.Match{Not: config.Matches{kind(route.KindASN, "13335")}}}}}}, true},
	} {
		// A way counts whichever it is, and whether anything names it or not.
		conf := &config.Config{Ways: []config.Way{{Name: "a"}, {Name: "b", Routes: test.routes}, {Name: "c"}}}
		if got := planOf(conf, "/conf").OnDemand["geoip"].Needed; got != test.want {
			t.Errorf("%s: the databases are needed = %v, want %v", name, got, test.want)
		}
	}
}
