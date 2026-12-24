package lists

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/checktest"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
)

// TestCheckLists covers the lists: their names, entries and sources; their downloads are checked with the ways.
func TestCheckLists(t *testing.T) {
	registerTagged(t)
	checktest.Run(t, Check, []checktest.Case[[]config.List]{
		{
			Name:      "list_name",
			Value:     []config.List{{Name: "My List", Entries: []string{"example.com"}}},
			WantError: `lists: the name "My List" is not made of lower-case letters, digits, "-" and "_", starting with a letter or a digit`,
		},
		{
			Name:      "list_without_source",
			Value:     []config.List{{Name: "ads"}},
			WantError: "lists[ads]: has neither entries nor sources",
		},
		{
			Name:      "list_file_and_url",
			Value:     []config.List{{Name: "ads", Sources: []config.Source{{File: "a.txt", URL: "https://example.com/a.txt"}}}},
			WantError: "lists[ads]: sources[0] file and url cannot both be set",
		},
		{
			Name:      "list_format",
			Value:     []config.List{{Name: "ads", Sources: []config.Source{{File: "a.dat", Format: "dat"}}}},
			WantError: `lists[ads]: sources[0] format "dat" is not a format, which are abp, auto, autoproxy, clash, geoip, geosite, singbox, test_tagged, text`,
		},
		{
			Name:      "list_option_unknown",
			Value:     []config.List{{Name: "ads", Sources: []config.Source{{File: "a.txt", Options: map[string][]string{"nope": {"cn"}}}}}},
			WantError: `lists[ads]: sources[0] format auto: option "nope" is unknown: the format takes attr, attribute, behavior, code, tag`,
		},
		{
			Name:      "list_option_of_its_format",
			Value:     []config.List{{Name: "cn", Sources: []config.Source{{File: "geo.dat", Format: "test_tagged", Options: map[string][]string{"tags": {"cn"}}}}}},
			WantError: `lists[cn]: sources[0] format test_tagged: option "tags" is unknown: the format takes tag, attr`,
		},
		{
			Name:      "list_option_required",
			Value:     []config.List{{Name: "cn", Sources: []config.Source{{File: "geo.dat", Format: "test_tagged"}}}},
			WantError: "lists[cn]: sources[0] format test_tagged: option tag is required",
		},
		{
			Name:      "list_format_without_content",
			Value:     []config.List{{Name: "cn", Entries: []string{"cn.example"}, Sources: []config.Source{{Format: "test_tagged", Options: map[string][]string{"tag": {"cn"}}}}}},
			WantError: "lists[cn]: sources[0] has neither file nor url",
		},
		{
			Name:      "list_entry",
			Value:     []config.List{{Name: "ads", Entries: []string{"ads.example", "not a domain"}}},
			WantError: `lists[ads]: entries[1] "not a domain" is no address, CIDR or domain`,
		},
	})
}

// The formats of package lists are those of the config, each with its own options.
func TestListFormats(t *testing.T) {
	registerTagged(t)
	valid := []config.List{
		{Name: "proxied", Sources: []config.Source{{URL: "https://example.com/proxied.txt", Format: "autoproxy"}}},
		{Name: "ads", Entries: []string{"ads.example"}, Sources: []config.Source{{URL: "https://example.com/filters.txt", Format: "abp"}}},
		{Name: "cn", Sources: []config.Source{{File: "./geo.dat", Format: "test_tagged", Options: map[string][]string{"tag": {"cn"}, "attr": {"ads", "1"}}}}},
	}
	if err := Check(valid); err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		list config.List
		want string
	}{
		"abp_option":       {config.List{Sources: []config.Source{{File: "a.txt", Format: "abp", Options: map[string][]string{"result": {"proxy"}}}}}, `lists[x]: sources[0] format abp: option "result" is unknown: the format takes none`},
		"autoproxy_option": {config.List{Sources: []config.Source{{File: "a.txt", Format: "autoproxy", Options: map[string][]string{"tag": {"cn"}}}}}, `lists[x]: sources[0] format autoproxy: option "tag" is unknown: the format takes none`},
		"tagged_option":    {config.List{Sources: []config.Source{{File: "a.dat", Format: "test_tagged", Options: map[string][]string{"tag": {"cn"}, "result": {"proxy"}}}}}, `lists[x]: sources[0] format test_tagged: option "result" is unknown: the format takes tag, attr`},
		"tagged_value":     {config.List{Sources: []config.Source{{File: "a.dat", Format: "test_tagged", Options: map[string][]string{"tag": {""}}}}}, "lists[x]: sources[0] format test_tagged: option tag is required"},
	} {
		if err := Check([]config.List{testutil.Named("x", tt.list)}); err == nil || err.Error() != tt.want {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

func TestListSources(t *testing.T) {
	registerTagged(t)
	dir := t.TempDir()
	section := []config.List{
		{Name: "local", Sources: []config.Source{{File: "./lists/corp.txt"}}},
		{Name: "remote", Entries: []string{"example.com"}, Sources: []config.Source{{URL: "https://example.com/a.txt", Download: config.Download{Interval: config.Duration(2 * time.Hour)}}}},
		{Name: "tagged", Sources: []config.Source{{URL: "https://example.com/geo.dat", Format: "test_tagged", Options: map[string][]string{"tag": {"cn"}, "attr": {"ads", "1"}}}}},
		{Name: "broken"},
		{Name: "untagged", Sources: []config.Source{{URL: "https://example.com/geo.dat", Format: "test_tagged"}}},
	}
	sources := Resolve(section, dir)
	if len(sources) != 3 {
		t.Fatalf("sources = %+v, want the three lists that are valid", sources)
	}
	if got, want := sources["tagged"], (List{Sources: []Source{{File: value.CacheFile(CacheDir(dir), "https://example.com/geo.dat"), Downloaded: true, Format: "test_tagged", Options: Options{"tag": {"cn"}, "attr": {"ads", "1"}}}}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("list = %+v, want %+v", got, want)
	}
	if got, want := sources["local"].Sources[0].File, filepath.Join(dir, "lists", "corp.txt"); got != want {
		t.Fatalf("file = %q, want %q, under the config directory", got, want)
	}
	if got := sources["remote"]; got.Sources[0].File != value.CacheFile(CacheDir(dir), "https://example.com/a.txt") || len(got.Entries) != 1 {
		t.Fatalf("list = %+v", got)
	}
	if got, want := CacheDir(dir), filepath.Join(dir, "cache", "lists"); got != want {
		t.Fatalf("CacheDir = %q, want %q", got, want)
	}
}
