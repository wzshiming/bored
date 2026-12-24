package lists

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/ways/route"
)

// has reports whether list holds target, a domain or an address, as the routes ask it of a connection there.
func has(list route.Condition, target string) bool {
	if list == nil {
		return false
	}
	r := route.NewRequest("tcp", net.JoinHostPort(target, "443"))
	r.Sniffed = true
	return list.Match(context.Background(), nil, &r) == route.Yes
}

// hasPort reports whether list holds the connections to port of a domain it does not hold.
func hasPort(list route.Condition, port int) bool {
	r := route.NewRequest("tcp", net.JoinHostPort("port.example", strconv.Itoa(port)))
	r.Sniffed = true
	return list.Match(context.Background(), nil, &r) == route.Yes
}

// hasProcess reports whether list holds the connections of the process name of this machine, at path.
func hasProcess(list route.Condition, name, path string) bool {
	r := route.NewRequest("tcp", "process.example:443")
	r.Sniffed = true
	r.Source = netip.MustParseAddrPort("127.0.0.1:50000")
	env := &route.Env{Process: func(context.Context, string, netip.AddrPort) (route.Process, bool) {
		return route.Process{Name: name, Path: path}, true
	}}
	return list.Match(context.Background(), env, &r) == route.Yes
}

// register registers format until the test ends.
func register(t *testing.T, format Format) {
	t.Helper()
	RegisterFormat(format)
	t.Cleanup(func() {
		formatsMu.Lock()
		delete(formats, format.Name)
		formatsMu.Unlock()
	})
}

// registerTagged registers a format with options, as those of the files that hold many lists.
func registerTagged(t *testing.T) {
	t.Helper()
	register(t, Format{Name: "test_tagged", Options: []string{"tag", "attr"}, New: func(options Options) (Decoder, error) {
		if tag, err := options.One("tag"); err != nil || tag == "" {
			return nil, errors.Join(err, errors.New("option tag is required"))
		}
		return decodeText, nil
	}})
}

func TestDecodeText(t *testing.T) {
	const text = `
# A list as they are published.
example.com            # itself and the domains under it
domain:Example.ORG
+.example.net
.under.example
*.wild.example
full:exact.example @ads
time.*.example
192.0.2.0/24, 2001:db8::1
198.51.100.7
keyword:Track
regexp:^ad[0-9]{1,3}\.example$ @ads # the commas are its own

regexp:(
include:other
not a domain
0.0.0.0 hosts.example
`
	var b Builder
	if err := decodeText(strings.NewReader(text), &b); err != nil || b.read != 12 || b.skipped != 4 {
		t.Fatalf("decodeText read %d, skipped %d, %v, want 12, 4, nil", b.read, b.skipped, err)
	}
	list := b.build()
	if _, ok := list.(*route.Set); !ok {
		t.Fatalf("a list of domains and networks is a %T, want a *route.Set", list)
	}
	for target, want := range map[string]bool{
		"example.com": true, "www.example.com": true, "notexample.com": false,
		"example.org": true, "a.b.example.org": true,
		"example.net": true, "x.example.net": true,
		"under.example": false, "x.under.example": true,
		"wild.example": false, "x.wild.example": true,
		"exact.example": true, "x.exact.example": false,
		"time.a.example":  true,
		"my-tracker.test": true, "trac.test": false,
		"ad1.example": true, "ad123.example": true, "ad1234.example": false,
		"hosts.example": false, "other": false,
		"192.0.2.9": true, "2001:db8::1": true, "198.51.100.7": true, "198.51.100.8": false, "0.0.0.0": false,
	} {
		if got := has(list, target); got != want {
			t.Errorf("the list holds %q = %v, want %v", target, got, want)
		}
	}
}

func TestSourceCheck(t *testing.T) {
	registerTagged(t)
	for _, tt := range []struct {
		source legacy
		want   string
	}{
		{legacy{Entries: []string{"example.com", "10.0.0.0/8", "keyword:ads", "regexp:^a,b$"}}, ""},
		{legacy{File: "/tmp/list.txt"}, ""},
		{legacy{File: "a", Format: "test_tagged", Options: Options{"tag": {"cn"}, "attr": {"ads", "cn"}}}, ""},
		{legacy{}, "has neither entries nor sources"},
		{legacy{File: "a", Format: "dat"}, `sources[0] format "dat" is not a format, which are abp, auto, autoproxy, clash, geoip, geosite, singbox, test_tagged, text`},
		{legacy{Entries: []string{"example.com"}, Format: FormatText}, "sources[0] has no file"},
		{legacy{File: "a", Options: Options{"tags": {"cn"}}}, `sources[0] format auto: option "tags" is unknown: the format takes attr, attribute, behavior, code, tag`},
		{legacy{File: "a", Format: FormatText, Options: Options{"tag": {"cn"}}}, `sources[0] format text: option "tag" is unknown: the format takes none`},
		{legacy{File: "a", Format: "test_tagged", Options: Options{"tag": {"cn"}, "tags": {"x"}}}, `sources[0] format test_tagged: option "tags" is unknown: the format takes tag, attr`},
		{legacy{File: "a", Format: "test_tagged", Options: Options{"tag": {"cn", "us"}}}, "sources[0] format test_tagged: option \"tag\" takes one value, not 2\noption tag is required"},
		{legacy{File: "a", Format: "test_tagged"}, "sources[0] format test_tagged: option tag is required"},
		{legacy{Entries: []string{"example.com", "a b"}}, `entries[1] "a b" is no address, CIDR or domain`},
		{legacy{Entries: []string{"regexp:("}}, `entries[0] "regexp:(" is no address, CIDR or domain`},
	} {
		err := asList(tt.source).Check()
		if tt.want == "" && err != nil || tt.want != "" && (err == nil || err.Error() != tt.want) {
			t.Errorf("%+v: Check() = %v, want %q", tt.source, err, tt.want)
		}
	}
}

// sections is a format of several lists in one file, each under a "[name]" line: a list takes the one its option tag
// names, as the lists of the formats that keep many in a file do.
func sections(options Options) (Decoder, error) {
	tag, err := options.One("tag")
	if err != nil || tag == "" {
		return nil, errors.Join(err, errors.New("option tag is required"))
	}
	return func(r io.Reader, b *Builder) error {
		content, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		found, inside := false, false
		for line := range strings.Lines(string(content)) {
			line = strings.TrimSpace(line)
			if name, ok := strings.CutPrefix(line, "["); ok {
				inside = name == tag+"]"
				found = found || inside
			} else if inside && line != "" {
				b.Text(line)
			}
		}
		if !found {
			return fmt.Errorf("has no section %q", tag)
		}
		return nil
	}, nil
}

// A format is one Format: it takes the options it defines, reads its content as it likes, and may hold more than
// domains and networks.
func TestRegisterFormat(t *testing.T) {
	register(t, Format{Name: "test_sections", Options: []string{"tag"}, New: sections})
	// A format of its own kind of list: the destination ports of its lines.
	register(t, Format{Name: "test_ports", New: func(options Options) (Decoder, error) {
		return func(r io.Reader, b *Builder) error {
			content, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			var ports []uint16
			for field := range strings.FieldsSeq(string(content)) {
				port, err := strconv.ParseUint(field, 10, 16)
				if b.Entry(err) {
					ports = append(ports, uint16(port))
				}
			}
			b.AddCondition(route.ConditionFunc(func(_ context.Context, _ *route.Env, r *route.Request) route.Result {
				if slices.Contains(ports, r.Port) {
					return route.Yes
				}
				return route.No
			}))
			return nil
		}, nil
	}})
	register(t, Format{Name: "test_panics", New: func(Options) (Decoder, error) {
		return func(io.Reader, *Builder) error { panic("out of range") }, nil
	}})
	if got := Formats(); !slices.Equal(got, []string{"abp", "auto", "autoproxy", "clash", "geoip", "geosite", "singbox", "test_panics", "test_ports", "test_sections", "text"}) {
		t.Fatalf("Formats() = %v", got)
	}
	for _, bad := range []Format{
		{Name: FormatText, New: newText},
		{Name: "", New: newText},
		{Name: "Not A Name", New: newText},
		{Name: "test_no_decoder"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("RegisterFormat(%+v) did not panic", bad)
				}
			}()
			RegisterFormat(bad)
		}()
	}

	dir := t.TempDir()
	write := func(name, content string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	geo := write("geo.txt", "[cn]\ncn.example\n203.0.113.0/24\n[ads]\nads.example\nnot an entry\n")
	ports := write("ports.txt", "443 8443 https\n")
	filters := write("filters.txt", "||ads.example^\nsite.example##.banner\n||ads.example/path\n||bad%host.example^\n")
	processes := write("processes.txt", "RULE-SET,other\nAND,((DOMAIN,a.example),(NETWORK,udp))\n")
	m := New(nil)
	defer m.Close()
	m.Configure(asLists(map[string]legacy{
		"cn":      {File: geo, Format: "test_sections", Options: Options{"tag": {"cn"}}},
		"ads":     {File: geo, Format: "test_sections", Options: Options{"tag": {"ads"}}, Entries: []string{"more-ads.example"}},
		"missing": {File: geo, Format: "test_sections", Options: Options{"tag": {"us"}}, Entries: []string{"kept.example"}},
		"web":     {File: ports, Format: "test_ports", Entries: []string{"web.example"}},
		"panics":  {File: ports, Format: "test_panics", Entries: []string{"kept.example"}},
		"unknown": {File: ports, Format: "test_unknown", Entries: []string{"kept.example"}},
		"filters": {File: filters, Format: FormatABP},
		"process": {File: processes, Format: FormatClash, Options: Options{"behavior": {"classical"}}, Entries: []string{"kept.example"}},
	}))
	// One file, a list of each of its parts.
	if cn := m.Get("cn"); !has(cn, "www.cn.example") || !has(cn, "203.0.113.7") || has(cn, "ads.example") {
		t.Fatal("the list of the section cn does not hold it alone")
	}
	if ads := m.Get("ads"); !has(ads, "ads.example") || !has(ads, "more-ads.example") || has(ads, "cn.example") {
		t.Fatal("the list of the section ads does not hold it and its entries alone")
	}
	if status := statusOf(t, m, "ads"); status.Entries != 2 || status.Skipped != 1 || status.Error != "" {
		t.Fatalf("status = %+v, want 2 entries and 1 left out", status)
	}
	// A list that is more than domains and networks holds them as well.
	web := m.Get("web")
	if !hasPort(web, 443) || !hasPort(web, 8443) || hasPort(web, 80) || !has(web, "web.example") {
		t.Fatal("the list of ports does not hold its ports and its entries")
	}
	if _, ok := web.(*route.Set); ok {
		t.Fatal("a list with a condition of its format is a Set alone")
	}
	if status := statusOf(t, m, "web"); status.Entries != 3 || status.Skipped != 1 {
		t.Fatalf("status = %+v, want 3 entries and 1 left out", status)
	}
	// What is well written but tells what a connection is not is ignored, which is not what could not be read.
	if status := statusOf(t, m, "filters"); status.Entries != 1 || status.Ignored != 2 || status.Skipped != 1 || status.Error != "" {
		t.Fatalf("status = %+v, want 1 entry, 2 ignored and 1 not understood", status)
	}
	// What a format cannot read, or cannot bear, and a format that is none leave a list its entries and an error.
	for name, want := range map[string]string{
		"missing": `has no section "us"`,
		"panics":  "the format failed on the content: out of range",
		"unknown": `format "test_unknown" is not a format`,
		"process": "holds no entry a connection is matched by",
	} {
		if status := statusOf(t, m, name); !strings.Contains(status.Error, want) || !has(m.Get(name), "kept.example") {
			t.Errorf("status of %s = %+v, want the error %q and its entries kept", name, status, want)
		}
	}

	// Other options are another list: it is read again at once.
	m.Configure(asLists(map[string]legacy{"cn": {File: geo, Format: "test_sections", Options: Options{"tag": {"ads"}}}}))
	if cn := m.Get("cn"); has(cn, "cn.example") || !has(cn, "ads.example") {
		t.Fatal("the list does not hold the section its options name now")
	}
}

func TestOptions(t *testing.T) {
	options := Options{"tag": {"cn"}, "attr": {"ads", "cn"}}
	if err := options.Only("tag", "attr", "more"); err != nil {
		t.Fatal(err)
	}
	if err := options.Only("tag"); err == nil || err.Error() != `option "attr" is unknown: the format takes tag` {
		t.Fatalf("Only = %v", err)
	}
	if err := (Options{}).Only(); err != nil {
		t.Fatal(err)
	}
	if tag, err := options.One("tag"); err != nil || tag != "cn" {
		t.Fatalf("One(tag) = %q, %v", tag, err)
	}
	if none, err := options.One("none"); err != nil || none != "" {
		t.Fatalf("One(none) = %q, %v", none, err)
	}
	if _, err := options.One("attr"); err == nil {
		t.Fatal("One of an option with two values succeeded")
	}
}

// legacy is a list of one source at most, as the tests write them.
type legacy struct {
	Entries    []string
	File       string
	Downloaded bool
	Format     string
	Options    Options
}

// asList is the List of l.
func asList(l legacy) List {
	list := List{Entries: l.Entries}
	if l.File != "" || l.Format != "" || len(l.Options) != 0 {
		list.Sources = []Source{{File: l.File, Downloaded: l.Downloaded, Format: l.Format, Options: l.Options}}
	}
	return list
}

// asLists are the Lists of lists.
func asLists(lists map[string]legacy) map[string]List {
	converted := make(map[string]List, len(lists))
	for name, l := range lists {
		converted[name] = asList(l)
	}
	return converted
}

// flatStatus is the Status of a list of one source at most, as the tests read it: its entries in all, and the state of
// its source.
type flatStatus struct {
	Name    string
	Entries int
	SourceStatus
}

// statusOf returns the status of the list name of m.
func statusOf(t *testing.T, m *Manager, name string) flatStatus {
	t.Helper()
	for _, status := range m.Status() {
		if status.Name == name {
			flat := flatStatus{Name: name, Entries: status.Entries}
			if len(status.Sources) > 1 {
				t.Fatalf("the list %q has %d sources", name, len(status.Sources))
			}
			if len(status.Sources) == 1 {
				flat.SourceStatus = status.Sources[0]
			}
			return flat
		}
	}
	t.Fatalf("no status of the list %q", name)
	return flatStatus{}
}

func TestManagerReadsEntriesAndFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "corp.txt")
	if err := os.WriteFile(file, []byte("corp.example\n10.0.0.0/8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	defer m.Close()
	m.Configure(asLists(map[string]legacy{
		"inline": {Entries: []string{"inline.example"}},
		"corp":   {File: file, Entries: []string{"extra.example"}},
		"gone":   {File: filepath.Join(dir, "missing.txt")},
	}))
	if !has(m.Get("inline"), "x.inline.example") {
		t.Fatal("the list of entries does not hold them")
	}
	corp := m.Get("corp")
	if !has(corp, "corp.example") || !has(corp, "extra.example") || !has(corp, "10.1.2.3") {
		t.Fatal("the list of a file does not hold its entries and those of the file")
	}
	if status := statusOf(t, m, "corp"); status.Entries != 3 || status.Error != "" || status.Updated.IsZero() {
		t.Fatalf("status = %+v, want 3 entries read", status)
	}
	if status := statusOf(t, m, "gone"); status.Error == "" || status.Entries != 0 || has(m.Get("gone"), "corp.example") {
		t.Fatalf("status of a missing file = %+v, want an error and an empty list", status)
	}
	if m.Get("unknown") != nil {
		t.Fatal("a name that is no list has a Set")
	}

	// A reload reads the file again, and drops the lists that are gone.
	if err := os.WriteFile(file, []byte("other.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.Configure(asLists(map[string]legacy{"corp": {File: file, Entries: []string{"extra.example"}}}))
	corp = m.Get("corp")
	if has(corp, "corp.example") || !has(corp, "other.example") || !has(corp, "extra.example") {
		t.Fatal("the list does not hold what its file holds now")
	}
	if m.Get("inline") != nil || len(m.Status()) != 1 {
		t.Fatal("a list the config dropped is still held")
	}

	// A file that can no longer be read leaves the list as it was.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	m.Configure(asLists(map[string]legacy{"corp": {File: file, Entries: []string{"extra.example"}}}))
	if status := statusOf(t, m, "corp"); status.Error == "" || !has(m.Get("corp"), "other.example") {
		t.Fatalf("status = %+v, want an error and the list as it was", status)
	}
}

// A file kept downloaded is no error while there is none, was updated when it was written, and is read once it is
// there.
func TestManagerReadsDownloads(t *testing.T) {
	file := filepath.Join(t.TempDir(), "download")
	config := asLists(map[string]legacy{"remote": {File: file, Downloaded: true, Entries: []string{"always.example"}}})
	m := New(nil)
	defer m.Close()
	m.Configure(config)
	if status := statusOf(t, m, "remote"); status.Error != "" || !status.Updated.IsZero() || !has(m.Get("remote"), "always.example") {
		t.Fatalf("status = %+v, want no error and the entries before the download", status)
	}
	if err := os.WriteFile(file, []byte("remote.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(file, before, before); err != nil {
		t.Fatal(err)
	}
	m.Configure(config)
	if status := statusOf(t, m, "remote"); !status.Updated.Equal(before) || status.Entries != 2 || !has(m.Get("remote"), "remote.example") {
		t.Fatalf("status = %+v, want the download of %v", status, before)
	}
	// Gone again, as when a cache is cleared, it leaves the list as it was.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	m.Configure(config)
	if status := statusOf(t, m, "remote"); status.Error != "" || !has(m.Get("remote"), "remote.example") {
		t.Fatalf("status = %+v, want the list as it was", status)
	}
}

func TestCheckContent(t *testing.T) {
	const page = "<html>not a list</html>\n"
	for _, tt := range []struct {
		content string
		ok      bool
	}{{"example.com\n", true}, {"", true}, {"# nothing yet\n", true}, {page, false}} {
		if err := CheckContent("", nil, []byte(tt.content)); (err == nil) != tt.ok {
			t.Errorf("CheckContent(%q) = %v", tt.content, err)
		}
	}
	if CheckContent("none", nil, []byte("example.com\n")) == nil {
		t.Error("a content of no format passed the check")
	}
	if err := CheckHosts([]byte("0.0.0.0 ads.example\n")); err != nil {
		t.Error(err)
	}
	if CheckHosts([]byte(page)) == nil {
		t.Error("a page passed the check of a hosts file")
	}
}

func TestNilManager(t *testing.T) {
	var m *Manager
	m.Configure(asLists(map[string]legacy{"a": {Entries: []string{"example.com"}}}))
	if m.Get("a") != nil || m.Status() != nil {
		t.Fatal("a nil Manager holds a list")
	}
	m.Close()
}

// TestExceptedEntries checks the entries after "!": what they stand for is not of the list, whether they are written
// by hand or in a file, while "! " starts a comment.
func TestExceptedEntries(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "ads.txt")
	if err := os.WriteFile(file, []byte("! a comment, not an exception\nads.example\n!keep.ads.example\n!regexp:^ok[0-9]\\.ads\\.example$\n10.0.0.0/8, !10.1.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(nil)
	defer m.Close()
	m.Configure(asLists(map[string]legacy{
		"hand": {Entries: []string{"example.com", "!www.example.com", "!*.cdn.example.com"}},
		"file": {File: file, Entries: []string{"!mine.ads.example"}},
	}))
	for name, cases := range map[string]map[string]bool{
		"hand": {"example.com": true, "api.example.com": true, "www.example.com": false, "a.cdn.example.com": false, "cdn.example.com": true},
		"file": {
			"ads.example": true, "x.ads.example": true, "keep.ads.example": false, "mine.ads.example": false,
			"ok1.ads.example": false, "ok12.ads.example": true, "comment": false,
			"10.2.0.1": true, "10.1.2.3": false,
		},
	} {
		for target, want := range cases {
			if got := has(m.Get(name), target); got != want {
				t.Errorf("list %s holds %q = %v, want %v", name, target, got, want)
			}
		}
	}
	if status := statusOf(t, m, "file"); status.Entries != 6 || status.Skipped != 0 {
		t.Fatalf("status = %+v, want the 5 entries of the file and the one by hand, the comment none", status)
	}
	if err := (asList(legacy{Entries: []string{"!"}})).Check(); err == nil {
		t.Fatal(`an entry of "!" alone passed the check`)
	}
	if err := (asList(legacy{Entries: []string{"!not a domain"}})).Check(); err == nil {
		t.Fatal(`"!" before what is no entry passed the check`)
	}
	if err := (asList(legacy{Entries: []string{"!www.example.com"}})).Check(); err != nil {
		t.Fatalf("an exception failed the check: %v", err)
	}
}

// A list gathers its entries and what each of its sources holds, each read in its format, and its exceptions except
// from them all.
func TestListOfSources(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	abp := write("abp.txt", "[Adblock Plus 2.0]\n||ads.example^\n||track.example^\nsite.example##.ad\n@@||www.mine.example^\n@@||x.clash.example^\n")
	clash := write("clash.yaml", "payload:\n  - DOMAIN-SUFFIX,clash.example\n  - IP-CIDR,192.0.2.0/24\n")
	m := New(nil)
	defer m.Close()
	m.Configure(map[string]List{"ads": {
		Entries: []string{"mine.example", "!track.example"},
		Sources: []Source{{File: abp}, {File: clash}, {File: filepath.Join(dir, "missing.txt")}},
	}})
	wantHeld(t, m.Get("ads"), map[string]bool{
		"mine.example": true, "a.ads.example": true, "a.clash.example": true, "192.0.2.9": true,
		// Excepted by the entries, though a source holds it.
		"track.example": false, "other.example": false,
		// Excepted by a source, though the entries or another source hold it.
		"www.mine.example": false, "x.clash.example": false, "y.clash.example": true,
	})
	var status Status
	for _, s := range m.Status() {
		if s.Name == "ads" {
			status = s
		}
	}
	if status.Entries != 2+4+2 || len(status.Sources) != 3 {
		t.Fatalf("status = %+v, want 8 entries of 3 sources", status)
	}
	if got := status.Sources[0]; got.Format != FormatABP || got.Entries != 4 || got.Ignored != 1 || got.Error != "" {
		t.Errorf("the first source = %+v, want 4 entries of abp and 1 ignored", got)
	}
	if got := status.Sources[1]; got.Format != FormatClash || got.Entries != 2 {
		t.Errorf("the second source = %+v, want 2 entries of clash", got)
	}
	// A source that cannot be read holds nothing, and fails alone.
	if got := status.Sources[2]; got.Error == "" || got.Entries != 0 {
		t.Errorf("the missing source = %+v, want its error", got)
	}
}
