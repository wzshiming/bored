package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bored/internal/lists"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"
)

// listHas reports whether list holds the domain, as the routes ask it of a connection to it.
func listHas(list route.Condition, domain string) bool {
	if list == nil {
		return false
	}
	r := route.NewRequest("tcp", domain+":443")
	r.Sniffed = true
	return list.Match(context.Background(), nil, &r) == route.Yes
}

// TestDownloadsAreReadInPlace has what the configuration names by URL downloaded and read by the runtime that runs,
// without a proxy restarting, and downloaded and read again once it is due.
func TestDownloadsAreReadInPlace(test *testing.T) {
	var version atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/l":
			_, _ = fmt.Fprintf(w, "listed%d.example\n", version.Load())
		case "/hosts":
			_, _ = fmt.Fprintf(w, "192.0.2.%d hosts.example\n", version.Load()+1)
		case "/no_proxy":
			_, _ = fmt.Fprintln(w, "direct.example")
		}
	}))
	defer server.Close()
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{testutil.Named("a", ttHTTPProxy(0, ""))},
		Lists:   []config.List{{Name: "l", Sources: []config.Source{{URL: server.URL + "/l", Format: lists.FormatText}}}},
		DNS: config.DNS{Resolvers: []config.Resolver{{Name: "g",
			Servers: []string{"127.0.0.1"}, HostsFiles: []config.HostsFile{{URL: server.URL + "/hosts"}},
		}}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	address := ttWaitStatus(test, app, func(status entry.Status) bool {
		return len(status.Rules) == 1 && status.Rules[0].Running
	}).Rules[0].Address
	read := func(statuses []lists.Status) bool {
		source := statuses[0].Sources[0]
		if source.Error != "" {
			test.Fatalf("%s: %s", statuses[0].Name, source.Error)
		}
		return !source.Loading && source.Entries != 0 && !source.Updated.IsZero()
	}
	ttWaitUntil(test, "the downloads", func() bool {
		return read(app.listStatuses()) && read(app.hostsFileStatuses()) && listHas(app.lists.Get("l"), "listed0.example")
	})
	version.Store(1)
	// Downloaded long ago, they are due again once their downloads start anew, as with another interval.
	for _, file := range []string{
		value.CacheFile(lists.CacheDir(app.dir), server.URL+"/l"),
		value.CacheFile(dns.HostsCacheDir(app.dir), server.URL+"/hosts"),
	} {
		if err := os.WriteFile(file+".meta", []byte(`{"checked":"2020-01-01T00:00:00Z"}`), 0o644); err != nil {
			test.Fatal(err)
		}
	}
	if err := app.set(test, func(conf *config.Config) { conf.Download.Interval = config.Duration(2 * time.Hour) }); err != nil {
		test.Fatal(err)
	}
	ttWaitUntil(test, "the next downloads", func() bool {
		return listHas(app.lists.Get("l"), "listed1.example") && read(app.listStatuses()) && read(app.hostsFileStatuses())
	})
	if status := app.Status(); !status.Rules[0].Running || status.Rules[0].Address != address {
		test.Fatalf("a download restarted the proxy: %+v", status.Rules[0])
	}
	if err := app.set(test, func(conf *config.Config) { conf.NoProxy.FromFile = []string{server.URL + "/no_proxy"} }); err != nil {
		test.Fatal(err)
	}
	ttWaitUntil(test, "no_proxy", func() bool {
		app.applyMu.Lock()
		defer app.applyMu.Unlock()
		return slices.Equal(app.noProxy, []string{"direct.example"})
	})
}

// TestProbeThroughAWayEscapesTheTUN checks that while a TUN runs, a request through a way, as those of the downloads,
// dials its first hop over the base that escapes the TUN rather than into it, and as before once it stops.
func TestProbeThroughAWayEscapesTheTUN(test *testing.T) {
	previousNoProxy := chain.NoProxy
	chain.NoProxy = hostmatcher.NewMatcher(nil)
	test.Cleanup(func() { chain.NoProxy = previousNoProxy })
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "ok")
	}))
	defer server.Close()

	// On a port of its own, which it keeps when the TUN starting restarts it.
	exitPort, exitAddress := ttFreePort(test)
	app, recorder := ttNewTUNApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "exit", Listen: ttLoopback(exitPort)}},
		Ways:    []config.Way{{Name: "via", Hops: []config.Hop{{"socks5://" + exitAddress}}}},
	}, &capturetest.TUNOpener{})
	ttStart(test, app)
	// request makes one through the way via, and counts the dials of its first hop over the escape of the TUN so far.
	request := func() int {
		test.Helper()
		response, err := (&http.Client{Transport: app.prober.Through("via")}).Get(server.URL)
		if err != nil {
			test.Fatal(err)
		}
		response.Body.Close()
		_, dialed := recorder.recorded()
		count := 0
		for _, address := range dialed {
			if address == exitAddress {
				count++
			}
		}
		return count
	}
	if count := request(); count != 0 {
		test.Fatalf("without a TUN the first hop was dialed over its escape %d times", count)
	}
	if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled = true }); err != nil {
		test.Fatal(err)
	}
	ttWaitStatus(test, app, func(status entry.Status) bool {
		return ttRule(status, "exit").Running && ttRule(status, sections.EntryTUN).Tun == capturetest.Interface
	})
	during := request()
	if during == 0 {
		test.Fatal("while the TUN runs the first hop was not dialed over its escape")
	}
	if err := app.set(test, func(conf *config.Config) { conf.TUN.Enabled = false }); err != nil {
		test.Fatal(err)
	}
	if after := request(); after != during {
		test.Fatal("once the TUN stopped the first hop was still dialed over its escape")
	}
}
