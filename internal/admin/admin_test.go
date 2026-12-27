package admin

import (
	"io"
	"net/http"
	"testing"

	"github.com/wzshiming/bored/config"
)

// TestServersShareAndSplitAnAddress moves the metrics and the API together and apart.
func TestServersShareAndSplitAnAddress(t *testing.T) {
	first, second := freeAddress(t), freeAddress(t)
	s := Servers{}
	t.Cleanup(s.Stop)
	text := func(text string) func() http.Handler {
		return func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) })
		}
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(at config.Address, path string) string {
		response, err := client.Get("http://" + at.String() + path)
		if err != nil {
			return ""
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return string(body)
	}
	apply := func(metrics, rest config.Address) {
		t.Helper()
		conf := config.Admin{Metrics: config.Endpoint{Listen: metrics}, API: config.API{Endpoint: config.Endpoint{Listen: rest}}}
		sites := Sites(conf, text("metrics"), text("api"))
		s.Release(sites)
		if err := s.Serve(sites); err != nil {
			t.Fatal(err)
		}
	}
	want := func(at config.Address, metrics, rest string) {
		t.Helper()
		if got, also := get(at, "/metrics"), get(at, "/apis/status"); got != metrics || also != rest {
			t.Errorf("%s serves %q and %q, want %q and %q", at, got, also, metrics, rest)
		}
	}
	apply(first, second)
	want(first, "metrics", "metrics")
	want(second, "api", "api")
	apply(second, second)
	want(first, "", "")
	want(second, "metrics", "api")
	apply(second, first)
	want(first, "api", "api")
	want(second, "metrics", "metrics")
	apply(first, "")
	want(first, "metrics", "metrics")
	want(second, "", "")
	apply("", first)
	want(first, "api", "api")
	apply(first, first)
	want(first, "metrics", "api")
	s.Stop()
	want(first, "", "")
}
