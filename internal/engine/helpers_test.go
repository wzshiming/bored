package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"
	"github.com/wzshiming/permuteproxy"

	_ "github.com/wzshiming/permuteproxy/protocols/socks5"
	"github.com/wzshiming/socks4"
	"github.com/wzshiming/socks5"
)

// requestThrough fetches target through proxyURL, nil for none; a refused proxy yields an error that is never a timeout.
func requestThrough(test *testing.T, proxyURL *url.URL, target string) (int, error) {
	test.Helper()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return connection, connection.SetDeadline(time.Now().Add(2 * time.Second))
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DialContext: dial, DisableKeepAlives: true}
	if proxyURL == nil {
		proxyURL, transport.Proxy = &url.URL{}, nil
	}
	switch proxyURL.Scheme {
	case "socks5":
		proxy, err := socks5.NewDialer(proxyURL.String())
		if err != nil {
			test.Fatal(err)
		}
		proxy.ProxyDial = dial
		transport.Proxy, transport.DialContext = nil, proxy.DialContext
	case "socks4":
		proxy, err := socks4.NewDialer(proxyURL.String())
		if err != nil {
			test.Fatal(err)
		}
		proxy.ProxyDial = dial
		transport.Proxy, transport.DialContext = nil, proxy.DialContext
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get(target)
	if err != nil {
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			test.Fatalf("request through %s timed out instead of being refused: %v", proxyURL.Redacted(), err)
		}
		return 0, err
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	return response.StatusCode, nil
}

func occupyPort(test *testing.T) net.Listener {
	test.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { listener.Close() })
	return listener
}

// ttHTTPTarget serves "target" over HTTP until the test ends.
func ttHTTPTarget(test *testing.T) *httptest.Server {
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, "target")
	}))
	test.Cleanup(target.Close)
	return target
}

func startEchoServer(test *testing.T) net.Listener {
	test.Helper()
	listener := occupyPort(test)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		io.Copy(connection, connection)
	}()
	return listener
}

func startMultiEchoServer(test *testing.T) net.Listener {
	test.Helper()
	listener := occupyPort(test)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				io.Copy(connection, connection)
			}()
		}
	}()
	return listener
}

func assertTunnelEcho(test *testing.T, connection net.Conn, reader io.Reader, payload string) {
	test.Helper()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		test.Fatal(err)
	}
	if _, err := io.WriteString(connection, payload); err != nil {
		test.Fatalf("write %q: %v", payload, err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, reply); err != nil {
		test.Fatalf("read %q: %v", payload, err)
	}
	if string(reply) != payload {
		test.Fatalf("echo = %q, want %q", reply, payload)
	}
}

func assertTunnelClosed(test *testing.T, connection net.Conn) {
	test.Helper()
	if err := connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		test.Fatal(err)
	}
	size, err := connection.Read(make([]byte, 1))
	if size != 0 || err == nil {
		test.Fatalf("Read after reload = (%d, %v), want EOF or reset", size, err)
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		test.Fatalf("reload did not close the tunnel: %v", err)
	}
}

func assertListenerClosed(test *testing.T, address string) {
	test.Helper()
	connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
	if err == nil {
		connection.Close()
		test.Errorf("stale listener at %s", address)
	}
}

// waitForSnapshot reads the statistics of app, its rules in the order of its status, until ready takes them.
func waitForSnapshot(test *testing.T, app *testApp, ready func(statistics) bool) statistics {
	test.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		snapshot := gather(test, app.metrics)
		order := app.Status().Rules
		at := func(rule ruleStatistics) int {
			return slices.IndexFunc(order, func(status entry.RuleStatus) bool { return status.Name == rule.Name })
		}
		slices.SortStableFunc(snapshot.Rules, func(a, b ruleStatistics) int { return at(a) - at(b) })
		if ready(snapshot) {
			return snapshot
		}
		select {
		case <-deadline.C:
			test.Fatalf("statistics did not converge: %+v", snapshot)
		case <-ticker.C:
		}
	}
}

// testListenBridgers serve the hops of the fake schemes slow, dropped and retry, each set by the test using it.
var testListenBridgers sync.Map

func init() {
	for _, scheme := range []string{"slow", "dropped", "retry"} {
		permuteproxy.RegisterNetwork(scheme, permuteproxy.NetworkSpec{
			Plane:       permuteproxy.Stream,
			AddressKind: permuteproxy.AddressHost,
			NewClient: func(previous permuteproxy.Network, _ string) (permuteproxy.Network, error) {
				bridger, ok := testListenBridgers.Load(scheme)
				if !ok {
					return nil, errors.New("no " + scheme + " hop in this test")
				}
				return bridger.(*testListenBridger).client(previous), nil
			},
		})
	}
}

// useTestListenBridger serves the hops of scheme with bridger until the test ends.
func useTestListenBridger(test *testing.T, scheme string, bridger *testListenBridger) {
	testListenBridgers.Store(scheme, bridger)
	test.Cleanup(func() { testListenBridgers.Delete(scheme) })
}

// testListenBridger builds hops that dial through the previous hop and listen with listen.
type testListenBridger struct {
	listen func(context.Context, string) (net.Listener, error)
	builds atomic.Int32
}

func (bridger *testListenBridger) client(previous permuteproxy.Network) permuteproxy.Network {
	bridger.builds.Add(1)
	return permuteproxy.NetworkFuncs{
		DialContextFunc: previous.DialContext,
		ListenFunc: func(ctx context.Context, _, address string) (net.Listener, error) {
			return bridger.listen(ctx, address)
		},
	}
}

type droppedListener struct{}

func (*droppedListener) Accept() (net.Conn, error) {
	return nil, errors.New("listener dropped")
}

func (*droppedListener) Close() error {
	return nil
}

func (*droppedListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4zero, Port: 12345}
}

// fingerprintsFor are the fingerprints of what conf runs, by name, its no_proxy list being noProxy: those that start it
// anew, and those of all that a reload replaces in it.
func fingerprintsFor(test *testing.T, conf *config.Config, noProxy ...string) map[string]string {
	test.Helper()
	restarts, prints := printsFor(test, conf, noProxy...)
	for name, print := range restarts {
		prints[name] += print
	}
	return prints
}

// printsFor are the fingerprints of what starts what conf runs anew, by name, and of what is replaced in it.
func printsFor(test *testing.T, conf *config.Config, noProxy ...string) (restarts, replaces map[string]string) {
	test.Helper()
	if err := sections.Resolve(conf); err != nil {
		test.Fatal(err)
	}
	conf.NoProxy = config.NoProxy{List: noProxy}
	a := New(test.TempDir())
	defer a.Stop()
	a.tproxy = &capturetest.TProxy{}
	s := a.assemble(conf, nil)
	restarts, replaces = map[string]string{}, map[string]string{}
	for _, r := range rulesOf(conf) {
		restarts[r.Name] = s.fingerprint(r)
		replaces[r.Name] = s.serves(r) + s.leaves(r)
	}
	return restarts, replaces
}

// ttHTTPProxy is a proxy that serves http on 127.0.0.1:port, a free one for 0, and dials by way, empty for this machine.
func ttHTTPProxy(port uint32, way string) config.Proxy {
	return config.Proxy{Listen: ttLoopback(port), Protocols: []config.Protocol{{Type: config.ProtocolHTTP}}, ForwardWay: way}
}

// ttLoopback is port of 127.0.0.1.
func ttLoopback(port uint32) config.Address { return config.Address(fmt.Sprintf("127.0.0.1:%d", port)) }

// ttRule is the state of the rule called name in status, zero for none.
func ttRule(status entry.Status, name string) entry.RuleStatus {
	for _, rule := range status.Rules {
		if rule.Name == name {
			return rule
		}
	}
	return entry.RuleStatus{}
}

// envShuntSetenv sets NO_PROXY and ONLY_PROXY (unset when empty) in both spellings, and the chain matchers bridge derives
// from them once at init.
func envShuntSetenv(test *testing.T, noProxy, onlyProxy string) {
	test.Helper()
	for _, name := range []string{"no_proxy", "NO_PROXY"} {
		test.Setenv(name, noProxy)
	}
	for _, name := range []string{"only_proxy", "ONLY_PROXY"} {
		test.Setenv(name, onlyProxy)
		if onlyProxy == "" {
			os.Unsetenv(name)
		}
	}
	previousNoProxy, previousOnlyProxy := chain.NoProxy, chain.OnlyProxy
	test.Cleanup(func() { chain.NoProxy, chain.OnlyProxy = previousNoProxy, previousOnlyProxy })
	chain.NoProxy, chain.OnlyProxy = envShuntMatcher(noProxy), envShuntMatcher(onlyProxy)
}

func envShuntMatcher(list string) hostmatcher.Matcher {
	if list == "" {
		return nil
	}
	return hostmatcher.NewMatcher(strings.Split(list, ","))
}
