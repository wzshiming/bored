package noproxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/value"
)

func TestGetListFromFiles(t *testing.T) {
	home := t.TempDir()
	homeEnv := "HOME"
	if runtime.GOOS == "windows" {
		homeEnv = "USERPROFILE"
	}
	t.Setenv(homeEnv, home)
	if err := os.WriteFile(filepath.Join(home, "no_proxy.txt"), []byte("home.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, hostname := range []string{"first.example", "second.example"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "no_proxy.txt"), []byte(hostname+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		noProxy := config.NoProxy{FromFile: []string{"./no_proxy.txt", "~/no_proxy.txt"}}
		want := []string{"home.example", hostname}
		slices.Sort(want)
		if got := GetList(noProxy, dir, nil); !reflect.DeepEqual(got, want) {
			t.Fatalf("GetList(%q) = %v, want %v", dir, got, want)
		}
	}
}

// A URL is read from what it was downloaded into, by nothing here, and skipped until then.
func TestGetListOfDownloads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the URL was requested")
	}))
	defer server.Close()
	url, dir := server.URL+"/no_proxy.txt", t.TempDir()
	noProxy := config.NoProxy{List: []string{"inline.example"}, FromFile: []string{url, "./missing.txt"}}
	if got := URLs(noProxy); !slices.Equal(got, []string{url}) || len(noProxy.FromFile) != 2 {
		t.Fatalf("URLs = %v", got)
	}
	if got := GetList(noProxy, dir, nil); !slices.Equal(got, []string{"inline.example"}) {
		t.Fatalf("GetList before the download = %v", got)
	}
	file := value.CacheFile(CacheDir(dir), url)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("remote.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GetList(noProxy, dir, nil); !slices.Equal(got, []string{"inline.example", "remote.example"}) {
		t.Fatalf("GetList = %v", got)
	}
}

// The entries of the domains among the hosts and networks are domains of the rules, those of a name with those under it.
func TestDomains(t *testing.T) {
	list := []string{"localhost", ".corp.example", "*.svc.example", "Intranet.Example:8080", "10.0.0.0/8", "192.168.1.1", "[::1]:22", "*", "bad domain"}
	got := Domains(list)
	for i, domain := range got {
		got[i] = strings.ToLower(domain)
	}
	slices.Sort(got)
	want := []string{"*.corp.example", "*.intranet.example", "*.localhost", "*.svc.example", "intranet.example", "localhost"}
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("Domains = %q, want %q", got, want)
	}
}
