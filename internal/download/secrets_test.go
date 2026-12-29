package download

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/wzshiming/bored/internal/lib/log"
)

func TestWithoutSecrets(t *testing.T) {
	for raw, want := range map[string]string{
		"https://example.com/list.txt":                 "https://example.com/list.txt",
		"https://bob:secret@example.com/list?a=1&b=se": "https://xxxxx@example.com/list?xxxxx",
		"https://secret@example.com/list":              "https://xxxxx@example.com/list",
		"https://example.com/list?secret":              "https://example.com/list?xxxxx",
		"https://bob:secret@exa mple.com/%zz":          "<invalid url>",
	} {
		if got := withoutSecrets(raw); got != want {
			t.Errorf("withoutSecrets(%q) = %q, want %q", raw, got, want)
		}
	}
}

// Neither the log nor the status of a download tells the secrets of its URL, whatever becomes of it.
func TestDownloadsTellNoSecrets(t *testing.T) {
	var out bytes.Buffer
	log.SetHandler(slog.NewTextHandler(&out, nil))
	t.Cleanup(func() { log.SetHandler(nil) })
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "a.example\n")
		case "/long":
			_, _ = io.WriteString(w, strings.Repeat("a", 2048))
		case "/moved":
			http.Redirect(w, r, "http://eve:SECRET@127.0.0.1:1/?token=SECRET", http.StatusFound)
		default:
			http.Error(w, "gone", http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	base := strings.Replace(s.URL, "http://", "http://bob:SECRET@", 1)
	for name, address := range map[string]string{
		"ok": base + "/ok", "status": base + "/gone", "long": base + "/long", "moved": base + "/moved",
		"refused": "http://bob:SECRET@127.0.0.1:1/list",
	} {
		file := target(t.TempDir(), address+"?token=SECRET")
		file.MaxSize = 1024
		m, _ := newManager(t)
		m.Configure(listing(file))
		eventually(t, name, func() bool {
			status := m.Status("l")[0]
			return status.Error != "" || !status.Updated.IsZero()
		})
		status := m.Status("l")[0]
		m.Close()
		if strings.Contains(status.Error, "SECRET") {
			t.Errorf("%s: the status tells %q", name, status.Error)
		}
		if (status.Error == "") != (name == "ok") {
			t.Errorf("%s: the download ended with %q", name, status.Error)
		}
	}
	if told := out.String(); strings.Contains(told, "SECRET") || strings.Count(told, "msg=Download") != 5 {
		t.Errorf("the log tells:\n%s", told)
	}
}
