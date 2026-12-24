package ways

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/hostmatcher"

	_ "github.com/wzshiming/permuteproxy/protocols/httpproxy"
)

// envShuntElsewhere matches neither the hop nor the target.
const envShuntElsewhere = "192.0.2.1"

func TestEnvShuntDialsThroughBase(test *testing.T) {
	for _, scenario := range []struct {
		name, noProxy, onlyProxy string
		forward                  bool
		direct                   bool
	}{
		{name: "no_proxy-hit", noProxy: "127.0.0.1", direct: true},
		{name: "no_proxy-cidr-hit", noProxy: "127.0.0.0/8", direct: true},
		{name: "no_proxy-miss", noProxy: envShuntElsewhere},
		{name: "only_proxy-miss", onlyProxy: envShuntElsewhere, direct: true},
		{name: "no_proxy-empty"},
		// The target of a forward stays on its way.
		{name: "no_proxy-hit-forward", noProxy: "127.0.0.1", forward: true},
		{name: "only_proxy-miss-forward", onlyProxy: envShuntElsewhere, forward: true},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			hop, target := occupyPort(test), occupyPort(test)
			envShuntSetenv(test, scenario.noProxy, scenario.onlyProxy)
			dialed := envShuntDial(test, !scenario.forward, hop.Addr().String(), target.Addr().String())
			want := "tcp " + hop.Addr().String()
			if scenario.direct {
				want = "tcp " + target.Addr().String()
			}
			if !slices.Equal(dialed, []string{want}) {
				test.Fatalf("dials of the base = %q, want only %q", dialed, want)
			}
			envShuntAssertIdle(test, hop)
			envShuntAssertIdle(test, target)
		})
	}
}

// envShuntSetenv sets NO_PROXY and ONLY_PROXY (unset when empty) in both spellings, and the chain matchers bridge
// derives from them once at init.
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

// envShuntDial builds the dialer of a way of one http hop over a recording base, that of a forward unless shunts, dials
// target with it, and returns the base's dials.
func envShuntDial(test *testing.T, shunts bool, hop, target string) []string {
	test.Helper()
	recorder := &envShuntBase{}
	opts := testOptions(test, config.Way{Hops: routeHops("http://" + hop)}, "hop", recorder)
	opts.EnvShunts = shunts
	dialer, err := NewDialer(context.Background(), opts)
	if err != nil {
		test.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	connection, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		test.Fatalf("dial %s by the way: %v", target, err)
	}
	connection.Close()
	return recorder.recorded()
}

// envShuntBase records each dial and returns a pipe whose far end grants an HTTP CONNECT, so no dial leaves the process.
type envShuntBase struct {
	mu     sync.Mutex
	dialed []string
}

func (base *envShuntBase) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	base.mu.Lock()
	base.dialed = append(base.dialed, network+" "+address)
	base.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if request, err := http.ReadRequest(bufio.NewReader(server)); err == nil && request.Method == http.MethodConnect {
			io.WriteString(server, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
	}()
	return client, nil
}

func (base *envShuntBase) recorded() []string {
	base.mu.Lock()
	defer base.mu.Unlock()
	return slices.Clone(base.dialed)
}

// envShuntAssertIdle fails when listener has a connection waiting, which only a dial around the base can leave.
func envShuntAssertIdle(test *testing.T, listener net.Listener) {
	test.Helper()
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		test.Fatal(err)
	}
	if connection, err := listener.Accept(); err == nil {
		connection.Close()
		test.Fatalf("%s accepted a connection, want every dial through the base", listener.Addr())
	}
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
