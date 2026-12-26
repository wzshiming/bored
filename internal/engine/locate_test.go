package engine

import (
	"compress/gzip"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/download"
	"github.com/wzshiming/bored/internal/geoip"
	"github.com/wzshiming/bored/internal/servers"
)

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestLocateDownloadsTheDatabases has the first public address asked for download them, though no route needs them, and
// tells them pending until then; nothing is downloaded or told while IP location is off.
func TestLocateDownloadsTheDatabases(t *testing.T) {
	const source = "iptoasn-ip2asn-"
	on := config.GeoIP{Country: source + "country", ASN: source + "asn", ResolveDomains: new(false), Download: config.Download{ForwardWay: "via"}}
	off := on
	off.Enabled = new(false)
	app := newTestApp(t, &config.Config{GeoIP: off, Ways: []config.Way{{Name: "via"}}})
	var asked atomic.Int32
	open := make(chan struct{})
	app.downloads = download.New(download.Options{Changed: app.takeDownloads, Through: func(string) http.RoundTripper {
		return roundTripper(func(r *http.Request) (*http.Response, error) {
			asked.Add(1)
			select {
			case <-open:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			body, writer, err := os.Pipe()
			if err != nil {
				return nil, err
			}
			packed := gzip.NewWriter(writer)
			_, err = packed.Write([]byte("8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE\n"))
			if err := errors.Join(err, packed.Close(), writer.Close()); err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: body, ContentLength: -1, Request: r}, nil
		})
	}})
	if err := app.Reload(); err != nil {
		t.Fatal(err)
	}
	locate := func(address string) (geoip.Located, bool) {
		t.Helper()
		all, err := app.locator.Locate(geoip.LocateRequest{Addresses: []string{address}, Resolve: []string{"localhost"}})
		if err != nil {
			t.Fatal(err)
		}
		located, ok := all[address]
		return located, ok
	}
	if got, ok := locate("8.8.8.8"); ok || app.locator.Databases().State != geoip.StateDisabled {
		t.Fatalf("while it is off, Locate = %+v and the databases are %+v", got, app.locator.Databases())
	}
	if err := app.set(t, func(conf *config.Config) { conf.GeoIP = on }); err != nil {
		t.Fatal(err)
	}
	// A name the request lists is resolved, though resolve_domains is off.
	ttWaitUntil(t, "localhost", func() bool {
		got, _ := locate("localhost")
		return got.Status == geoip.StatusFound && got.Private && slices.Contains(got.Resolved, got.IP)
	})
	if status := app.downloads.Status(groupDatabases); len(status) != 0 || app.locator.Databases().State != geoip.StateIdle {
		t.Fatalf("the databases are %+v before a public address is asked for", status)
	}
	if got, _ := locate("8.8.8.8"); got.Status != geoip.StatusPending {
		t.Fatalf("Locate = %+v, want it pending", got)
	}
	ttWaitUntil(t, "the downloads", func() bool { return asked.Load() != 0 })
	if got, _ := locate("8.8.8.8"); got.Status != geoip.StatusPending || app.locator.Databases().State != geoip.StateLoading {
		t.Fatalf("while they are downloaded, Locate = %+v and the databases are %+v", got, app.locator.Databases())
	}
	close(open)
	want := geoip.Located{Status: geoip.StatusFound, IP: "8.8.8.8", Info: geoip.Info{Country: "US", ASN: 15169, Org: "GOOGLE"}}
	ttWaitUntil(t, "the location", func() bool {
		got, _ := locate("8.8.8.8")
		if got.Status == geoip.StatusFailed {
			t.Fatalf("Locate = %+v", got)
		}
		return reflect.DeepEqual(got, want)
	})
	if state := app.locator.Databases(); state != (geoip.Databases{State: geoip.StateReady}) {
		t.Fatalf("the databases are %+v", state)
	}
	if err := app.set(t, func(conf *config.Config) { conf.GeoIP = off }); err != nil {
		t.Fatal(err)
	}
	if got, ok := locate("8.8.8.8"); ok || len(app.downloads.Status(groupDatabases)) != 0 {
		t.Fatalf("once it is off again, Locate = %+v", got)
	}
}

// TestLocateTellsWhyADownloadFailed also stops the engine while a download and lookups are under way.
func TestLocateTellsWhyADownloadFailed(t *testing.T) {
	app := newTestApp(t, &config.Config{GeoIP: config.GeoIP{Download: config.Download{ForwardWay: "via"}}, Ways: []config.Way{{Name: "via"}}})
	app.downloads = download.New(download.Options{Changed: app.takeDownloads, Through: func(string) http.RoundTripper {
		return roundTripper(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		})
	}})
	if err := app.Reload(); err != nil {
		t.Fatal(err)
	}
	request := geoip.LocateRequest{Addresses: []string{"8.8.8.8"}}
	ttWaitUntil(t, "the failure", func() bool {
		all, err := app.locator.Locate(request)
		return err == nil && all["8.8.8.8"].Status == geoip.StatusFailed && all["8.8.8.8"].Error != ""
	})
	if state := app.locator.Databases(); state.State != geoip.StateFailed || state.Error == "" {
		t.Fatalf("the databases are %+v", state)
	}
	stopped := make(chan struct{})
	go func() {
		app.Stop()
		app.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine does not stop")
	}
}

// TestServersAreListedBySection follows the reloads, and tells no URL.
func TestServersAreListedBySection(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(file, []byte("Host box own\n  HostName 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := newTestApp(t, &config.Config{
		SSHConfig: config.SSHConfig{Enabled: true, File: file},
		Servers:   []config.Server{{Name: "own", URLs: config.Hop{"socks5://user:secret@192.0.2.2:1080"}}},
	})
	check := func(want ...servers.Listed) {
		t.Helper()
		if err := app.Reload(); err != nil {
			t.Fatal(err)
		}
		if got := *app.servers.Load(); !slices.Equal(got, want) {
			t.Fatalf("servers = %+v, want %+v", got, want)
		}
	}
	check(servers.Listed{Name: "own", Section: "servers"}, servers.Listed{Name: "box", Section: "ssh_config"})
	if err := app.set(t, func(conf *config.Config) { conf.Servers = nil }); err != nil {
		t.Fatal(err)
	}
	check(servers.Listed{Name: "box", Section: "ssh_config"}, servers.Listed{Name: "own", Section: "ssh_config"})
}
