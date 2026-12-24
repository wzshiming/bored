package ways

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/dns/fakeip"
	"github.com/wzshiming/bored/internal/ways/route"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/netflow"
	"github.com/wzshiming/netflow/flowtest"
	"github.com/wzshiming/netflow/sniff"
)

// testWait bounds every wait of the tests.
const testWait = 5 * time.Second

// routeMatch are conditions of one kind.
func routeMatch(kind string, values ...string) config.Match {
	return config.Match{Kinds: map[string][]string{kind: values}}
}

// routeHops are hops of one URL each.
func routeHops(urls ...string) []config.Hop {
	hops := make([]config.Hop, len(urls))
	for i, url := range urls {
		hops[i] = config.Hop{url}
	}
	return hops
}

// routeWay is a way that forks every way a way can: its routes end the path, leave after the hop before the fork, and go on
// through hops of their own, one of which forks again.
func routeWay() config.Way {
	return config.Way{
		Hops: routeHops("http://gate.hop:1"),
		Routes: []config.Route{
			{Match: routeMatch("domain", "ads.example", "*.ads.example"), Action: config.ActionReject},
			{Match: routeMatch("domain", "keep.cn.example")},
			{Match: routeMatch("list", "cn"), Action: config.ActionDirect},
			{Match: routeMatch("geoip", "private"), Action: config.ActionDirect},
			{Match: routeMatch("domain", "*.jp.example"), Hops: routeHops("http://jp.hop:2"), Routes: []config.Route{
				{Match: routeMatch("port", "22"), Action: config.ActionReject},
				// Written as those of a way are: the hop nearest to the destination first.
				{Match: routeMatch("domain", "*.osaka.jp.example"), Hops: routeHops("http://osaka-exit.hop:4", "http://osaka.hop:3")},
			}},
			{Match: routeMatch("protocol", "http"), Hops: routeHops("http://jp.hop:2")},
		},
	}
}

// namedWays are the way auto, whose routes send connections on by the way office, at its fork and after the hop of a
// route, and office, whose own routes send HTTP from this machine.
func namedWays() []config.Way {
	return []config.Way{{Name: "auto", Hops: routeHops("http://gate.hop:1"), Routes: []config.Route{
		{Match: routeMatch("domain", "*.office.example"), ForwardWay: "office"},
		{Match: routeMatch("domain", "*.deep.example"), Hops: routeHops("http://jp.hop:2"), Routes: []config.Route{{ForwardWay: "office"}}},
	}}, {Name: "office", Hops: routeHops("http://office.hop:5"), Routes: []config.Route{
		{Match: routeMatch("protocol", "http"), Action: config.ActionDirect},
	}}}
}

// routeBase dials nothing: each dial is recorded with the CONNECTs made over it, as "gate.hop:1 > example.com:443",
// the hops a connection crosses, each an HTTP proxy, and its target.
type routeBase struct {
	mu    sync.Mutex
	paths []string
}

func (base *routeBase) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	base.mu.Lock()
	index := len(base.paths)
	base.paths = append(base.paths, address)
	base.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		reader := bufio.NewReader(server)
		for {
			request, err := http.ReadRequest(reader)
			if err != nil || request.Method != http.MethodConnect {
				return
			}
			base.mu.Lock()
			base.paths[index] += " > " + request.Host
			base.mu.Unlock()
			io.WriteString(server, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
	}()
	return client, nil
}

func (base *routeBase) recorded() []string {
	base.mu.Lock()
	defer base.mu.Unlock()
	return slices.Clone(base.paths)
}

// sniffedContext is the ctx a sniff.Handler serves a flow with, an HTTP request to host that it read; the flow is
// served until the test ends.
func sniffedContext(test *testing.T, host string) context.Context {
	test.Helper()
	client, server := net.Pipe()
	done := make(chan struct{})
	test.Cleanup(func() {
		close(done)
		client.Close()
	})
	go client.Write([]byte("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"))
	got := make(chan context.Context, 1)
	handler := &sniff.Handler{Handler: netflow.HandlerFunc(func(ctx context.Context, f netflow.Flow) {
		got <- ctx
		<-done
	})}
	go handler.ServeFlow(context.Background(), flowtest.NewFlow("tcp", netip.MustParseAddrPort("192.0.2.1:80"), netip.MustParseAddrPort("192.168.1.7:50000"), server))
	select {
	case ctx := <-got:
		if sniff.ProtocolOf(ctx) != sniff.HTTP || netflow.Domain(ctx) != host {
			test.Fatalf("the flow was sniffed as %q to %q, want http to %q", sniff.ProtocolOf(ctx), netflow.Domain(ctx), host)
		}
		return ctx
	case <-time.After(testWait):
		test.Fatal("the flow was not sniffed")
		return nil
	}
}

// testEnv answers the routes: the list cn is there, an address of a
// private network is private and any other is nowhere known, and no domain has an address.
func testEnv(test testing.TB) *route.Env {
	test.Helper()
	var cn route.SetBuilder
	cn.Domains().AddExact("cn.example")
	cn.Domains().AddUnder("cn.example")
	if err := cn.AddPrefix(netip.MustParsePrefix("203.0.113.0/24")); err != nil {
		test.Fatal(err)
	}
	list := cn.Build()
	return &route.Env{
		Locate: func(_ context.Context, addr netip.Addr) (route.Location, error) {
			if addr.IsPrivate() || addr.IsLoopback() {
				return route.Location{Private: true}, nil
			}
			return route.Location{}, errors.New("no databases")
		},
		List: func(name string) route.Condition {
			if name != "cn" {
				return nil
			}
			return list
		},
	}
}

// noPool is the pool of a machine whose captures give no fake addresses.
func noPool() *fakeip.Pool { return nil }

// resolvedWays are ways, checked and resolved, beside the list cn.
func resolvedWays(test *testing.T, ways []config.Way) []config.Way {
	test.Helper()
	if err := (settings{ways: ways, lists: []string{"cn"}}).check(); err != nil {
		test.Fatal(err)
	}
	return Resolve(ways, sameHops)
}

func sameHops(hops []config.Hop) []config.Hop { return hops }

// testOptions are the options of the dialer of way, called name, for a proxy, over base.
func testOptions(test *testing.T, way config.Way, name string, base bridge.Dialer) Options {
	return Options{Name: "auto", Way: way, WayName: name, Base: base, Env: testEnv(test), FakeIP: noPool, EnvShunts: true}
}

// pathDialer is a dialer of a way that keeps what is told of its dials: where each leaves from, and its path of routes.
type pathDialer struct {
	bridge.Dialer
	tree []TreeHop

	mu sync.Mutex
	// dials are the dials of each hop, by its index in the tree, and routes how often each path of routes was taken.
	dials  []int
	routes map[string]int
}

// pathTold is what is told of one dial.
type pathTold struct {
	// told is whether it was told where it leaves from, exit.
	told bool
	exit int
	// urls are those of the hops it dialled.
	urls map[int]string
}

type pathKey struct{}

type dialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// newPathDialer builds the way of opts as a dialer that keeps what is told of its dials.
func newPathDialer(test *testing.T, opts Options) *pathDialer {
	test.Helper()
	d := &pathDialer{tree: Tree(opts.Way), routes: map[string]int{}}
	d.dials = make([]int, len(d.tree))
	opts.CountHop = func(index int, url string, inner bridge.Dialer) bridge.Dialer {
		return dialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
			d.mu.Lock()
			d.dials[index]++
			if told, ok := ctx.Value(pathKey{}).(*pathTold); ok {
				told.urls[index] = url
			}
			d.mu.Unlock()
			return inner.DialContext(ctx, network, address)
		})
	}
	opts.OnRoute = func(_ context.Context, path string) {
		d.mu.Lock()
		d.routes[path]++
		d.mu.Unlock()
	}
	opts.OnExit = func(ctx context.Context, hop int) {
		told := ctx.Value(pathKey{}).(*pathTold)
		told.told, told.exit = true, hop
	}
	dialer, err := NewDialer(context.Background(), opts)
	if err != nil {
		test.Fatal(err)
	}
	d.Dialer = dialer
	return d
}

// dial dials target and returns what was told of it.
func (d *pathDialer) dial(ctx context.Context, target string) (net.Conn, *pathTold, error) {
	told := &pathTold{urls: map[int]string{}}
	conn, err := d.Dialer.DialContext(context.WithValue(ctx, pathKey{}, told), "tcp", target)
	return conn, told, err
}

// path are the hops of told, from that it leaves from back to the one this machine dials.
func (d *pathDialer) path(told *pathTold) []int {
	path := []int{}
	for index := told.exit; index >= 0; index = d.tree[index].Parent {
		path = append(path, index)
	}
	return path
}
