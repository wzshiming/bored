package endpoint

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"

	"github.com/wzshiming/bored/config"
)

// freeAddress is an address of loopback nothing listens on.
func freeAddress(t *testing.T) config.Address {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return config.Address(listener.Addr().String())
}

// A Server follows its endpoint: it moves, gives its address to another once released and is turned off; by the same key
// it goes on as it is.
func TestServerFollowsItsEndpoint(t *testing.T) {
	first, second := freeAddress(t), freeAddress(t)
	var s, other Server
	t.Cleanup(func() { s.Stop(); other.Stop() })
	serve := func(s *Server, at config.Endpoint, key, text string) {
		t.Helper()
		s.Release(at)
		if err := s.Serve("test", at, key, func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) })
		}); err != nil {
			t.Fatal(err)
		}
	}
	get := func(address config.Address) string {
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		response, err := client.Get("http://" + address.String())
		if err != nil {
			return ""
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return string(body)
	}
	at := func(address config.Address) config.Endpoint { return config.Endpoint{Listen: address} }
	serve(&s, at(first), "a", "one")
	serve(&s, at(first), "a", "two")
	if got := get(first); got != "one" {
		t.Fatalf("served %q, want the handler of the same key kept", got)
	}
	serve(&s, at(first), "b", "two")
	if got := get(first); got != "two" {
		t.Fatalf("served %q, want the handler of another key", got)
	}
	if err := other.Serve("other", at(first), "a", http.NotFoundHandler); err == nil || !strings.HasPrefix(err.Error(), "other: ") {
		t.Fatalf("Serve at an address that is taken = %v", err)
	}
	s.Release(at(second))
	serve(&other, at(first), "a", "other")
	serve(&s, at(second), "c", "moved")
	if get(first) != "other" || get(second) != "moved" {
		t.Fatalf("served %q and %q after the move", get(first), get(second))
	}
	for name, off := range map[string]config.Endpoint{"without an address": {}, "with enabled false": {Enabled: new(false), Listen: second}} {
		serve(&s, at(second), "again", "again")
		if get(second) != "again" {
			t.Fatal("it is not served again")
		}
		if serve(&s, off, "", ""); get(second) != "" {
			t.Fatalf("it is served %s", name)
		}
	}
	s.Stop()
	if serve(&s, at(second), "d", "late"); get(second) != "" {
		t.Fatal("it is served once it stopped for good")
	}
}

// Another handler at the same address answers from the next request on, over the connection there is.
func TestServerChangesItsHandlerInPlace(t *testing.T) {
	at := config.Endpoint{Listen: freeAddress(t)}
	var s Server
	t.Cleanup(s.Stop)
	client := &http.Client{Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	for i, text := range []string{"one", "two"} {
		s.Release(at)
		if err := s.Serve("test", at, text, func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) })
		}); err != nil {
			t.Fatal(err)
		}
		var reused bool
		trace := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }})
		request, err := http.NewRequestWithContext(trace, http.MethodGet, "http://"+at.Listen.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if string(body) != text || reused != (i > 0) {
			t.Fatalf("served %q over a connection reused %v", body, reused)
		}
	}
}

func TestLoopbackRefusesOtherHosts(t *testing.T) {
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	loopback, any := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, &net.TCPAddr{IP: net.IPv4zero}
	for _, test := range []struct {
		address net.Addr
		host    string
		want    int
	}{
		{loopback, "127.0.0.1:9090", http.StatusOK},
		{loopback, "[::1]:9090", http.StatusOK},
		{loopback, "localhost:9090", http.StatusOK},
		{loopback, "rebind.example:9090", http.StatusForbidden},
		{any, "jumpway.lan:9090", http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		request.Host = test.host
		response := httptest.NewRecorder()
		guardLoopback(test.address, ok).ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("%s at %s = %d, want %d", test.host, test.address, response.Code, test.want)
		}
	}
}
