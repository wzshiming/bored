package engine

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bridge/chain"

	_ "github.com/wzshiming/sshd/directtcp"

	_ "github.com/wzshiming/sshd/tcpforward"
	"github.com/wzshiming/sshproxy"
)

// TestListenAndForwardByOneWay has a proxy and a forward listen on an SSH server and go out by it, by the one way both
// their listen_way and their forward_way name. Its routes are of what is dialled alone.
func TestListenAndForwardByOneWay(test *testing.T) {
	target := ttHTTPTarget(test)
	server, err := sshproxy.NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	server.Context = test.Context()
	var binds, dials atomic.Int32
	server.ProxyListen = func(ctx context.Context, network, address string) (net.Listener, error) {
		binds.Add(1)
		return chain.Local.Listen(ctx, network, address)
	}
	server.ProxyDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		if address != "inside.example:80" {
			return nil, fmt.Errorf("the server is asked for %s", address)
		}
		return chain.Local.DialContext(ctx, network, target.Listener.Addr().String())
	}
	if err := server.Start(test.Context()); err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { server.Close() })

	app := newTestApp(test, &config.Config{
		Proxies:  []config.Proxy{{Name: "proxy", Listen: ttLoopback(0), ListenWay: "far", ForwardWay: "far"}},
		Forwards: []config.Forward{{Name: "forward", Listen: ttLoopback(0), ListenWay: "far", Forward: "inside.example:80", ForwardWay: "far"}},
		Ways: []config.Way{{Name: "far",
			Hops:   []config.Hop{{server.ProxyURL()}},
			Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"domain": {"refused.example"}}}, Action: config.ActionReject}},
		}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := ttWaitStatus(test, app, func(status entry.Status) bool {
		return ttRule(status, "proxy").Running && ttRule(status, "forward").Running
	})
	if got := binds.Load(); got != 2 || !ttRule(status, "proxy").Remote || !ttRule(status, "forward").Remote {
		test.Fatalf("the server listens %d times, want both on it: %+v", got, status)
	}
	proxy := &url.URL{Scheme: "http", Host: ttRule(status, "proxy").Address}
	if code, err := requestThrough(test, proxy, "http://inside.example/"); err != nil || code != http.StatusOK || dials.Load() != 1 {
		test.Errorf("through the proxy = %d, %v by %d dials of the server, want 200 by 1", code, err, dials.Load())
	}
	if code, err := requestThrough(test, nil, "http://"+ttRule(status, "forward").Address); err != nil || code != http.StatusOK || dials.Load() != 2 {
		test.Errorf("through the forward = %d, %v by %d dials of the server, want 200 by 2", code, err, dials.Load())
	}
	if code, _ := requestThrough(test, proxy, "http://refused.example/"); code == http.StatusOK || dials.Load() != 2 {
		test.Errorf("what a route rejects = %d by %d dials of the server, want it refused by none", code, dials.Load())
	}
}
