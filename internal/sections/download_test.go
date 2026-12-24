package sections

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// TestValidateDownloads covers download at the top and those of the databases of geoip, the sources of the lists and
// the hosts files of the resolvers.
func TestValidateDownloads(t *testing.T) {
	office := []config.Way{{Name: "w"}}
	hostsFiles := func(files ...config.HostsFile) config.DNS {
		return config.DNS{Resolvers: []config.Resolver{{Name: "g", Servers: []string{"1.1.1.1"}, HostsFiles: files}}}
	}
	list := func(sources ...config.Source) []config.List {
		return []config.List{{Name: "ads", Sources: sources}}
	}
	const url = "https://example.com/a.txt"
	every := func(d time.Duration) *config.Config {
		return &config.Config{Download: config.Download{Interval: config.Duration(d)}}
	}
	runValidateCases(t, []validateCase{
		{
			// That at the top applies to the URLs alone: the files of this machine are read as they are.
			name: "way",
			conf: &config.Config{
				Ways: office, Download: config.Download{ForwardWay: "w"},
				GeoIP: config.GeoIP{Download: config.Download{Direct: true}},
				Lists: list(config.Source{URL: url}, config.Source{URL: "https://example.com/b.txt", Download: config.Download{Direct: true}}, config.Source{File: "./ads.txt"}),
				DNS:   hostsFiles(config.HostsFile{URL: "https://example.com/hosts"}, config.HostsFile{URL: "https://example.com/more", Download: config.Download{Direct: true}}, config.HostsFile{File: "./hosts"}),
			},
		},
		{
			// Direct without a way at the top downloads directly, as it would anyway.
			name: "direct_without_a_way_at_the_top",
			conf: &config.Config{GeoIP: config.GeoIP{Download: config.Download{Direct: true}}, Lists: list(config.Source{URL: url, Download: config.Download{Direct: true}})},
		},
		{
			name: "ways_of_their_own",
			conf: &config.Config{
				Ways: office, GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "w"}}, Lists: list(config.Source{URL: url, Download: config.Download{ForwardWay: "w"}}),
				DNS: hostsFiles(config.HostsFile{URL: url, Download: config.Download{ForwardWay: "w"}}),
			},
		},
		{name: "geoip_way", conf: &config.Config{Ways: office, GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "w"}}}},
		{
			// A forward is no way to download by.
			name: "geoip_way_that_is_a_forward",
			conf: &config.Config{
				Ways: office, Forwards: []config.Forward{{Name: "fixed", Listen: "127.0.0.1:0", Forward: "127.0.0.1:22"}},
				GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "fixed"}},
			},
			wantError: `geoip.download.forward_way "fixed" is not one of ways`,
		},
		{name: "way_unknown", conf: &config.Config{Ways: office, Download: config.Download{ForwardWay: "gone"}}, wantError: `download.forward_way "gone" is not one of ways`},
		{name: "direct_at_the_top", conf: &config.Config{Download: config.Download{Direct: true}}, wantError: "download.direct is only used by what is downloaded: without a way, download is direct"},
		{name: "interval", conf: every(6 * time.Hour)},
		{name: "interval_of_an_hour", conf: every(time.Hour)},
		{name: "interval_too_short", conf: every(30 * time.Minute), wantError: "download.interval 30m0s is shorter than 1h0m0s"},
		{
			name:      "geoip_way_and_direct",
			conf:      &config.Config{Ways: office, GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "w", Direct: true}}},
			wantError: "geoip.download.forward_way and geoip.download.direct cannot both be set",
		},
		{name: "geoip_way_unknown", conf: &config.Config{GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "gone"}}}, wantError: `geoip.download.forward_way "gone" is not one of ways`},
		{
			name:      "list_way_and_direct",
			conf:      &config.Config{Ways: office, Lists: list(config.Source{URL: url, Download: config.Download{ForwardWay: "w", Direct: true}})},
			wantError: "lists[ads].sources[0].download.forward_way and lists[ads].sources[0].download.direct cannot both be set",
		},
		{
			name:      "list_way_unknown",
			conf:      &config.Config{Lists: list(config.Source{File: "./ads.txt"}, config.Source{URL: url, Download: config.Download{ForwardWay: "gone"}})},
			wantError: `lists[ads].sources[1].download.forward_way "gone" is not one of ways`,
		},
		{
			name:      "list_way_without_url",
			conf:      &config.Config{Ways: office, Lists: list(config.Source{File: "./ads.txt", Download: config.Download{ForwardWay: "w"}})},
			wantError: "lists[ads]: sources[0] download is only used with url",
		},
		{
			name:      "list_direct_without_url",
			conf:      &config.Config{Ways: office, Download: config.Download{ForwardWay: "w"}, Lists: list(config.Source{File: "./ads.txt", Download: config.Download{Direct: true}})},
			wantError: "lists[ads]: sources[0] download is only used with url",
		},
		{
			name:      "list_interval_too_short",
			conf:      &config.Config{Lists: list(config.Source{URL: url, Download: config.Download{Interval: config.Duration(5 * time.Minute)}})},
			wantError: "lists[ads]: sources[0] download.interval 5m0s is shorter than 1h0m0s",
		},
		{
			name:      "hosts_file_way_and_direct",
			conf:      &config.Config{Ways: office, DNS: hostsFiles(config.HostsFile{URL: "https://example.com/hosts", Download: config.Download{ForwardWay: "w", Direct: true}})},
			wantError: "dns.resolvers[g].hosts_files[0].download.forward_way and dns.resolvers[g].hosts_files[0].download.direct cannot both be set",
		},
		{
			name:      "hosts_file_direct_without_url",
			conf:      &config.Config{Ways: office, DNS: hostsFiles(config.HostsFile{File: "./hosts", Download: config.Download{Direct: true}})},
			wantError: "dns.resolvers[g].hosts_files[0] download is only used with url",
		},
	})
}

// Download is read and written at the top of the config and by each URL; it is not written when unset.
func TestDownloadFieldsReadFromYAMLAndJSON(t *testing.T) {
	const text = `download:
    forward_way: w
    interval: 12h
geoip:
    download:
        direct: true
lists:
    - name: l
      sources:
        - url: https://example.com/l
          download:
            direct: true
dns:
    resolvers:
        - name: g
          hosts_files:
            - url: https://example.com/hosts
              download:
                direct: true
`
	want := &config.Config{
		Download: config.Download{ForwardWay: "w", Interval: config.Duration(12 * time.Hour)},
		GeoIP:    config.GeoIP{Download: config.Download{Direct: true}},
		Lists:    []config.List{{Name: "l", Sources: []config.Source{{URL: "https://example.com/l", Download: config.Download{Direct: true}}}}},
		DNS:      config.DNS{Resolvers: []config.Resolver{{Name: "g", HostsFiles: []config.HostsFile{{URL: "https://example.com/hosts", Download: config.Download{Direct: true}}}}}},
	}
	loaded, err := config.Parse([]byte(text))
	if err != nil || !reflect.DeepEqual(loaded, want) {
		t.Fatalf("loaded %+v, %v; want %+v", loaded, err, want)
	}
	out, err := yaml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{
		"\ndownload:\n    forward_way: w\n    interval: 12h0m0s\n",
		"\ngeoip:\n    download:\n        direct: true\n",
		"\n        - url: https://example.com/l\n          download:\n            direct: true\n",
		"\n            - url: https://example.com/hosts\n              download:\n                direct: true\n",
	} {
		if !strings.Contains("\n"+string(out), section) {
			t.Errorf("config yaml = %s, want %q", out, section)
		}
	}
	data, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	decoded := &config.Config{}
	if err := json.Unmarshal(data, decoded); err != nil || !reflect.DeepEqual(decoded, want) {
		t.Fatalf("decoded %+v, %v from %s; want %+v", decoded, err, data, want)
	}
	if !strings.Contains(string(data), `"download":{"forward_way":"w","interval":"12h0m0s"}`) || strings.Count(string(data), `"download":{"direct":true}`) != 3 {
		t.Errorf("config json = %s, want that at the top and three downloads", data)
	}
	for _, empty := range []any{config.Config{}, config.GeoIP{}, config.Source{}, config.HostsFile{}} {
		out, _ := yaml.Marshal(empty)
		data, _ := json.Marshal(empty)
		if strings.Contains(string(out)+string(data), "download") {
			t.Errorf("%T written as %s and %s, want no download", empty, out, data)
		}
	}
}
