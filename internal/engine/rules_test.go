package engine

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/shadowsocks"
)

func TestReloadAllProxiesAndAuth(test *testing.T) {
	app := newTestApp(test, &config.Config{Proxies: []config.Proxy{
		{Name: "direct", Listen: ttLoopback(0)},
		{Name: "auth", Listen: ttLoopback(0), Username: "alice", Password: "test-secret", Cipher: "aes-256-gcm"},
		{Name: "disabled", Listen: ttLoopback(0), Enabled: new(false)},
	}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 2 || status.Rules[0].Name != "direct" || status.Rules[1].Name != "auth" {
		test.Fatalf("enabled proxies: %+v", status.Rules)
	}
	for _, rule := range status.Rules {
		if rule.Kind != entry.KindProxy || !rule.Running || rule.Remote || rule.Error != "" || rule.Attempt != 0 {
			test.Fatalf("unexpected proxy status: %+v", rule)
		}
	}
	direct, auth := status.Rules[0].Address, status.Rules[1].Address
	target := ttHTTPTarget(test)
	for _, scenario := range []struct {
		name    string
		address string
		user    *url.Userinfo
		ss      bool
		code    int
	}{
		{name: "direct", address: direct, code: http.StatusOK},
		{name: "auth-required", address: auth, code: http.StatusProxyAuthRequired},
		{name: "auth-accepted", address: auth, user: url.UserPassword("alice", "test-secret"), code: http.StatusOK},
		{name: "ss-accepted", address: auth, ss: true, code: http.StatusOK},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			proxyURL := &url.URL{Scheme: "http", Host: scenario.address, User: scenario.user}
			transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
			if scenario.ss {
				proxy, err := shadowsocks.NewDialer("ss://aes-256-gcm:test-secret@" + scenario.address)
				if err != nil {
					test.Fatal(err)
				}
				transport.Proxy, transport.DialContext = nil, proxy.DialContext
			}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: time.Second}
			response, err := client.Get(target.URL)
			if err != nil {
				test.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != scenario.code {
				test.Fatalf("proxy status = %d, want %d", response.StatusCode, scenario.code)
			}
		})
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	for index, rule := range app.Status().Rules {
		if !rule.Running || rule.Address != status.Rules[index].Address {
			test.Fatalf("unchanged proxy listener replaced: before=%+v, after=%+v", status.Rules[index], rule)
		}
	}
}

func TestReloadCountsProxyTraffic(test *testing.T) {
	app := newTestApp(test, &config.Config{Proxies: []config.Proxy{{Name: "direct", Listen: ttLoopback(0)}}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	target := ttHTTPTarget(test)
	if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: app.Status().Rules[0].Address}, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("proxy response = %d, %v; want 200", code, err)
	}
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 1 {
			return false
		}
		rule := snapshot.Rules[0]
		return rule.Stats.Total == 1 && rule.Stats.Up > 0 && rule.Stats.Down > 0 && rule.Stats.Active == 0 &&
			len(rule.Targets) == 1 && rule.Targets[0].Stats.Active == 0
	})
	rule := snapshot.Rules[0]
	// The coarse Windows monotonic clock can measure a loopback dial as 0 ms.
	if rule.Name != "direct" || rule.Stats.Dials != 1 || rule.Stats.DialFailures != 0 || (runtime.GOOS != "windows" && rule.Stats.LatencyMs <= 0) {
		test.Fatalf("unexpected proxy statistics: %+v", rule)
	}
	entry := rule.Targets[0]
	if entry.Address != target.Listener.Addr().String() || entry.Via != "" || entry.Stats.Total != 1 {
		test.Fatalf("unexpected target statistics: %+v", entry)
	}
	if rule.Listen == nil || len(rule.Listen) != 0 || rule.Forward == nil || len(rule.Forward) != 0 {
		test.Fatalf("direct proxy has nonempty or null ways: %+v", rule)
	}
	waitForSnapshot(test, app, func(snapshot statistics) bool {
		rule := snapshot.Rules[0]
		return rule.Stats.RateUp > 0 && rule.Stats.RateDown > 0 &&
			rule.Targets[0].Stats.RateUp > 0 && rule.Targets[0].Stats.RateDown > 0
	})
}

func TestReloadCountsForwardTraffic(test *testing.T) {
	target := startEchoServer(test)
	app := newTestApp(test, &config.Config{Forwards: []config.Forward{{Name: "fwd", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 1 || status.Rules[0].Name != "fwd" || status.Rules[0].Kind != entry.KindForward || !status.Rules[0].Running || status.Rules[0].Target != target.Addr().String() {
		test.Fatalf("forward status = %+v, want fwd running to %s", status, target.Addr())
	}
	connection, err := net.DialTimeout("tcp", status.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		test.Fatal(err)
	}
	payload := "counted forward payload\n"
	if _, err := io.WriteString(connection, payload); err != nil {
		test.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(connection, reply); err != nil {
		test.Fatal(err)
	}
	if string(reply) != payload {
		test.Fatalf("forwarded payload = %q, want %q", reply, payload)
	}
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 1 || len(snapshot.Rules[0].Targets) != 1 {
			return false
		}
		entry := snapshot.Rules[0].Targets[0]
		return entry.Stats.Up == int64(len(payload)) && entry.Stats.Down == int64(len(payload))
	})
	rule := snapshot.Rules[0]
	entry := rule.Targets[0]
	if rule.Stats.Total != 1 || rule.Stats.Active != 1 || entry.Address != target.Addr().String() ||
		entry.Via != "" || entry.Stats.Total != 1 || entry.Stats.Active != 1 {
		test.Fatalf("unexpected forward statistics: %+v", rule)
	}
	if err := connection.Close(); err != nil {
		test.Fatal(err)
	}
	waitForSnapshot(test, app, func(snapshot statistics) bool {
		rule := snapshot.Rules[0]
		return rule.Stats.Active == 0 && rule.Targets[0].Stats.Active == 0
	})
}

func TestReloadDisconnectConnection(test *testing.T) {
	for _, scenario := range []struct {
		name  string
		proxy bool
	}{
		{name: "forward"},
		{name: "proxy", proxy: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			target := startEchoServer(test)
			conf := &config.Config{Forwards: []config.Forward{{Name: "entry", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}}}
			if scenario.proxy {
				conf = &config.Config{Proxies: []config.Proxy{{Name: "entry", Listen: ttLoopback(0)}}}
			}
			app := newTestApp(test, conf)
			if err := app.Reload(); err != nil {
				test.Fatal(err)
			}
			connection, err := net.DialTimeout("tcp", app.Status().Rules[0].Address, time.Second)
			if err != nil {
				test.Fatal(err)
			}
			defer connection.Close()
			if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				test.Fatal(err)
			}
			reader := bufio.NewReader(connection)
			client := connection.LocalAddr().String()
			if scenario.proxy {
				request, err := http.NewRequest(http.MethodConnect, "http://"+target.Addr().String(), nil)
				if err != nil {
					test.Fatal(err)
				}
				if err := request.Write(connection); err != nil {
					test.Fatal(err)
				}
				response, err := http.ReadResponse(reader, request)
				if err != nil {
					test.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusOK {
					test.Fatalf("CONNECT response = %s, want 200", response.Status)
				}
			}
			payload := "live connection payload"
			if _, err := io.WriteString(connection, payload); err != nil {
				test.Fatal(err)
			}
			reply := make([]byte, len(payload))
			if _, err := io.ReadFull(reader, reply); err != nil {
				test.Fatal(err)
			}
			if string(reply) != payload {
				test.Fatalf("echo = %q, want %q", reply, payload)
			}
			snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
				if len(snapshot.Rules) != 1 || len(snapshot.Rules[0].Connections) != 1 {
					return false
				}
				live := snapshot.Rules[0].Connections[0]
				return live.Stats.Up == int64(len(payload)) && live.Stats.Down == int64(len(payload))
			})
			live := snapshot.Rules[0].Connections[0]
			if live.ID == 0 || live.Client != client || live.Target != target.Addr().String() || live.Via != "" {
				test.Fatalf("connection = %+v, want client %q and target %q", live, client, target.Addr().String())
			}
			if err := app.metrics.Disconnect(live.ID); err != nil {
				test.Fatal(err)
			}
			if size, err := reader.Read(make([]byte, 1)); size != 0 || err == nil {
				test.Fatalf("Read after Disconnect = (%d, %v), want EOF or error", size, err)
			} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				test.Fatalf("Disconnect did not close the client: %v", err)
			}
			waitForSnapshot(test, app, func(snapshot statistics) bool {
				rule := snapshot.Rules[0]
				return rule.Connections != nil && len(rule.Connections) == 0 && rule.Stats.Active == 0 &&
					len(rule.Targets) == 1 && rule.Targets[0].Stats.Active == 0
			})
		})
	}
}

func TestReloadCountsNoProxyAsDirect(test *testing.T) {
	previousNoProxy := chain.NoProxy
	chain.NoProxy = hostmatcher.NewMatcher([]string{"example.invalid"})
	test.Cleanup(func() { chain.NoProxy = previousNoProxy })
	app := newTestApp(test, &config.Config{
		NoProxy: config.NoProxy{List: []string{"127.0.0.1"}},
		Proxies: []config.Proxy{{Name: "direct", Listen: ttLoopback(0), ForwardWay: "out"}},
		Ways:    []config.Way{{Name: "out", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	target := ttHTTPTarget(test)
	if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: app.Status().Rules[0].Address}, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("no_proxy response = %d, %v; want 200", code, err)
	}
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 1 || len(snapshot.Rules[0].Targets) != 1 {
			return false
		}
		rule := snapshot.Rules[0]
		return rule.Stats.Total == 1 && rule.Stats.Active == 0 && rule.Targets[0].Stats.Active == 0
	})
	rule := snapshot.Rules[0]
	entry := rule.Targets[0]
	if rule.Stats.Dials != 1 || rule.Stats.DialFailures != 0 || entry.Address != target.Listener.Addr().String() ||
		entry.Via != "" || entry.Stats.Total != 1 {
		test.Fatalf("unexpected no_proxy statistics: %+v", rule)
	}
	if len(rule.Forward) != 1 || rule.Forward[0].Index != 0 || rule.Forward[0].ParentIndex != -1 || len(rule.Forward[0].URLs) != 1 {
		test.Fatalf("unexpected hops of the way: %+v", rule.Forward)
	}
	hop := rule.Forward[0].URLs[0]
	if hop.URL != "socks5://127.0.0.1:1" || hop.Stats.Dials != 0 {
		test.Fatalf("no_proxy did not bypass the way: %+v", hop)
	}
}

func TestReloadForwardHalfClose(test *testing.T) {
	target := occupyPort(test)
	done := make(chan error, 1)
	go func() {
		connection, err := target.Accept()
		if err != nil {
			done <- err
			return
		}
		defer connection.Close()
		if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			done <- err
			return
		}
		request, err := io.ReadAll(connection)
		if err != nil {
			done <- err
			return
		}
		_, err = io.WriteString(connection, "reply: "+string(request))
		done <- err
	}()
	app := newTestApp(test, &config.Config{Forwards: []config.Forward{{Name: "fwd", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	connection, err := net.DialTimeout("tcp", app.Status().Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		test.Fatal(err)
	}
	payload := strings.Repeat("half-close", 32*1024)
	if _, err := io.WriteString(connection, payload); err != nil {
		test.Fatal(err)
	}
	if err := connection.(*net.TCPConn).CloseWrite(); err != nil {
		test.Fatal(err)
	}
	reply, err := io.ReadAll(connection)
	if err != nil {
		test.Fatal(err)
	}
	if string(reply) != "reply: "+payload {
		test.Fatalf("half-close response = %d bytes, want %d bytes", len(reply), len("reply: ")+len(payload))
	}
	if err := <-done; err != nil {
		test.Fatal(err)
	}
	waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 1 || len(snapshot.Rules[0].Targets) != 1 {
			return false
		}
		rule := snapshot.Rules[0]
		return rule.Stats.Total == 1 && rule.Stats.Up == int64(len(payload)) && rule.Stats.Down == int64(len(reply)) &&
			rule.Stats.Active == 0 && rule.Targets[0].Stats.Active == 0
	})
}

func TestReloadForwardIgnoresNoProxy(test *testing.T) {
	previousNoProxy := chain.NoProxy
	chain.NoProxy = hostmatcher.NewMatcher([]string{"127.0.0.1"})
	test.Cleanup(func() { chain.NoProxy = previousNoProxy })
	target := startEchoServer(test)
	app := newTestApp(test, &config.Config{
		NoProxy: config.NoProxy{List: []string{"127.0.0.1"}},
		Forwards: []config.Forward{
			{Name: "fwd", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String()), ForwardWay: "out"},
		},
		Ways: []config.Way{{Name: "out", Hops: []config.Hop{{"socks5://127.0.0.1:1"}}}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 1 || !status.Rules[0].Running {
		test.Fatalf("unexpected forward status: %+v", status)
	}
	connection, err := net.DialTimeout("tcp", status.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		test.Fatal(err)
	}
	payload := "must not be echoed\n"
	if _, err := io.WriteString(connection, payload); err != nil {
		test.Fatal(err)
	}
	reply := make([]byte, len(payload))
	received, err := connection.Read(reply)
	if received != 0 || err == nil {
		test.Fatalf("no_proxy bypassed the way of the forward: reply=%q, err=%v", reply[:received], err)
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		test.Fatalf("forward connection timed out instead of closing: %v", err)
	}
}

func TestReloadReusesRemoteListenConfig(test *testing.T) {
	var attempts atomic.Int32
	bridger := &testListenBridger{listen: func(ctx context.Context, address string) (net.Listener, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("temporary bind failure")
		}
		return chain.Local.Listen(ctx, "tcp", address)
	}}
	useTestListenBridger(test, "retry", bridger)
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "remote", Listen: "0.0.0.0:0", ListenWay: "far"}},
		Ways:    []config.Way{{Name: "far", Hops: []config.Hop{{"far"}}}},
		Servers: []config.Server{{Name: "far", URLs: config.Hop{"retry://remote"}}},
	})
	if err := app.Reload(); err == nil || err.Error() != `remote: temporary bind failure` {
		test.Fatalf("initial remote failure = %v", err)
	}
	status := ttWaitStatus(test, app, func(status entry.Status) bool { return status.Rules[0].Running })
	if attempts.Load() != 2 || bridger.builds.Load() != 1 || !status.Rules[0].Remote {
		test.Fatalf("remote listener was not reused: attempts=%d, builds=%d, status=%+v", attempts.Load(), bridger.builds.Load(), status)
	}
}

func TestReloadProtocolSelection(test *testing.T) {
	conf := &config.Config{Proxies: []config.Proxy{
		{Name: "multi", Listen: ttLoopback(0), Password: "shared", Protocols: []config.Protocol{
			{Type: "http", Username: "alice"},
			{Type: "socks5", Username: "bob", Password: "bob-secret"},
		}},
		{Name: "socks", Listen: ttLoopback(0), Protocols: []config.Protocol{{Type: "socks5"}}},
	}}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 2 || !status.Rules[0].Running || !status.Rules[1].Running {
		test.Fatalf("unexpected status: %+v", status)
	}
	multi, socks := status.Rules[0].Address, status.Rules[1].Address
	target := ttHTTPTarget(test)
	alice, bob := url.UserPassword("alice", "shared"), url.UserPassword("bob", "bob-secret")
	for _, scenario := range []struct {
		name  string
		proxy *url.URL
		code  int
	}{
		{name: "http_alice", proxy: &url.URL{Scheme: "http", Host: multi, User: alice}, code: http.StatusOK},
		{name: "http_bob", proxy: &url.URL{Scheme: "http", Host: multi, User: bob}, code: http.StatusProxyAuthRequired},
		{name: "http_anonymous", proxy: &url.URL{Scheme: "http", Host: multi}, code: http.StatusProxyAuthRequired},
		{name: "socks5_bob", proxy: &url.URL{Scheme: "socks5", Host: multi, User: bob}, code: http.StatusOK},
		{name: "socks5_alice", proxy: &url.URL{Scheme: "socks5", Host: multi, User: alice}},
		{name: "socks4_not_selected", proxy: &url.URL{Scheme: "socks4", Host: multi, User: url.User("alice")}},
		{name: "socks_proxy_rejects_http", proxy: &url.URL{Scheme: "http", Host: socks}},
		{name: "socks_proxy_socks5", proxy: &url.URL{Scheme: "socks5", Host: socks}, code: http.StatusOK},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			if code, err := requestThrough(test, scenario.proxy, target.URL); code != scenario.code || (err == nil) != (scenario.code != 0) {
				test.Fatalf("status = %d, err = %v; want status %d", code, err, scenario.code)
			}
		})
	}
	proxy := value.Get(conf.Proxies, "multi")
	proxy.Protocols = proxy.Protocols[1:]
	testutil.Put(&conf.Proxies, "multi", proxy)
	if err := app.store.Save(conf); err != nil {
		test.Fatal(err)
	}
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	if address := app.ruleAddress("socks"); address != socks {
		test.Fatalf("changing multi replaced the listener of socks: %q, want %q", address, socks)
	}
	multi = app.ruleAddress("multi")
	if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: multi, User: alice}, target.URL); err == nil {
		test.Fatalf("HTTP still served after dropping it: status %d", code)
	}
	if code, err := requestThrough(test, &url.URL{Scheme: "socks5", Host: multi, User: bob}, target.URL); err != nil || code != http.StatusOK {
		test.Fatalf("SOCKS5 after reload = %d, %v", code, err)
	}
}
