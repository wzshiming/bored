package geoip

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// The databases are read from what they were downloaded into, once they were, and anew once it changes; no request is
// made.
func TestDatabasesAreReadFromTheDownloads(t *testing.T) {
	// Not a TempDir of the test: the database stays mapped, and Windows does not remove a mapped file.
	cache, err := os.MkdirTemp("", "geoip")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(cache)
	settings := Settings{CountrySource: "iptoasn-ip2asn-country", ASNSource: "iptoasn-ip2asn-asn", DownloadPath: t.TempDir(), CachePath: cache}
	urls, err := settings.URLs()
	if err != nil || len(urls) == 0 || slices.ContainsFunc(urls, func(url string) bool { return !strings.HasPrefix(url, "https://") }) {
		t.Fatalf("URLs = %v, %v", urls, err)
	}
	r := NewResolver()
	if err := r.Configure(settings); err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddr("8.8.8.8")
	if _, err := r.Resolve(context.Background(), addr); err == nil || r.state != StateFailed {
		t.Fatalf("a lookup without the databases = %v", err)
	}
	// Told again of the same settings, as after a download, it forgets the failure.
	if err := r.Configure(settings); err != nil || r.state != StateIdle {
		t.Fatalf("Configure = %v, state = %v", err, r.state)
	}
	country := func() string {
		info, _ := r.readers.country(addr)
		return info
	}
	eventually := func(want string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); country() != want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("country = %q, want %q", country(), want)
			}
		}
	}
	download(t, settings, "https://iptoasn.com/data/ip2asn-v4.tsv.gz", "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n")
	eventually("US")
	if info, err := r.Resolve(context.Background(), addr); err != nil || info != (Info{Country: "US", ASN: 15169, Org: "GOOGLE"}) {
		t.Fatalf("Resolve = %+v, %v", info, err)
	}
	download(t, settings, "https://iptoasn.com/data/ip2asn-v4.tsv.gz", "8.8.8.0\t8.8.8.255\t15169\tCA\tGOOGLE-CANADA\n")
	eventually("CA")
	if off, err := (Settings{Disabled: true}).URLs(); err != nil || len(off) != 0 {
		t.Fatalf("URLs without IP location = %v, %v", off, err)
	}
	for _, name := range append(CountrySources(), ASNSources()...) {
		s := Settings{CountrySource: name}
		if slices.Contains(ASNSources(), name) {
			s = Settings{ASNSource: name}
		}
		if urls, err := s.URLs(); err != nil || len(urls) < 2 {
			t.Errorf("%s: URLs = %v, %v", name, urls, err)
		}
	}
}

// download writes rows as the program that downloads url does.
func download(t *testing.T, settings Settings, url, rows string) {
	t.Helper()
	var content bytes.Buffer
	packed := gzip.NewWriter(&content)
	if _, err := packed.Write([]byte(rows)); err != nil {
		t.Fatal(err)
	}
	if err := packed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings.File(url), content.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
