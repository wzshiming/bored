package engine

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture/capturetest"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"golang.org/x/crypto/ssh"
)

// exitProxy is an HTTP proxy whose tunnels all lead to the echo of its own, whatever they ask for: name, then what it is
// sent.
func exitProxy(test *testing.T, name string) string {
	test.Helper()
	return "http://" + testutil.TCPServer(test, func(conn net.Conn) {
		defer conn.Close()
		reader := bufio.NewReader(conn)
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n"+name)
		io.Copy(conn, reader)
	})
}

// tunnelThrough opens a tunnel through the proxy at address and returns the name of the exit it leaves by.
func tunnelThrough(test *testing.T, address string, header ...string) (net.Conn, string) {
	test.Helper()
	conn, status := connectThrough(test, address, header...)
	if status != http.StatusOK {
		test.Fatalf("CONNECT = %d", status)
	}
	return conn, readName(test, conn)
}

func connectThrough(test *testing.T, address string, header ...string) (net.Conn, int) {
	test.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	test.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(ttWait))
	io.WriteString(conn, "CONNECT 192.0.2.80:80 HTTP/1.1\r\nHost: 192.0.2.80:80\r\n"+strings.Join(append(header, ""), "\r\n")+"\r\n")
	// Read by the byte, for what follows the response to be left to the tunnel.
	var head []byte
	for !strings.HasSuffix(string(head), "\r\n\r\n") {
		b := make([]byte, 1)
		if _, err := io.ReadFull(conn, b); err != nil {
			test.Fatalf("response %q: %v", head, err)
		}
		head = append(head, b...)
	}
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(string(head))), &http.Request{Method: http.MethodConnect})
	if err != nil {
		test.Fatal(err)
	}
	return conn, response.StatusCode
}

func readName(test *testing.T, conn io.Reader) string {
	test.Helper()
	name := make([]byte, 1)
	if _, err := io.ReadFull(conn, name); err != nil {
		test.Fatal(err)
	}
	return string(name)
}

// TestReloadReplacesTheExitOfAProxy changes, one after the other, what the way of a proxy is made of: the proxy listens on,
// the tunnel of before goes on through the exit it has, and the next one leaves by the new one.
func TestReloadReplacesTheExitOfAProxy(test *testing.T) {
	exits := map[string]config.Hop{"a": {exitProxy(test, "a")}, "b": {exitProxy(test, "b")}}
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "p", Listen: ttLoopback(0), ForwardWay: "out"}},
		Ways:    []config.Way{{Name: "out", Hops: []config.Hop{exits["a"]}}},
		Servers: []config.Server{{Name: "s", URLs: exits["b"]}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	address := app.ruleAddress("p")
	conn, name := tunnelThrough(test, address)
	if name != "a" {
		test.Fatalf("left by %s", name)
	}
	for _, change := range []struct {
		name   string
		change func(*config.Config)
		want   string
	}{
		{"hops", func(conf *config.Config) { testutil.Put(&conf.Ways, "out", config.Way{Hops: []config.Hop{{"s"}}}) }, "b"},
		{"server", func(conf *config.Config) { testutil.Put(&conf.Servers, "s", config.Server{URLs: exits["a"]}) }, "a"},
		{"routes", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "out", config.Way{Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"port": {"80"}}}, Hops: []config.Hop{exits["b"]}}}})
		}, "b"},
		{"another way", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "other", config.Way{Hops: []config.Hop{exits["a"]}})
			testutil.Put(&conf.Proxies, "p", config.Proxy{Listen: ttLoopback(0), ForwardWay: "other"})
		}, "a"},
	} {
		if err := app.set(test, change.change); err != nil {
			test.Fatal(err)
		}
		if got := app.ruleAddress("p"); got != address {
			test.Fatalf("%s: listens on %s, before on %s", change.name, got, address)
		}
		assertTunnelEcho(test, conn, conn, "still through a\n")
		if _, name := tunnelThrough(test, address); name != change.want {
			test.Fatalf("%s: left by %s, want %s", change.name, name, change.want)
		}
	}
}

// TestADialUnderWayIsCountedByTheWayItTook reloads the way of a proxy while a client waits for its server: the connection is
// shown through that, and is of none of the routes that are new.
func TestADialUnderWayIsCountedByTheWayItTook(test *testing.T) {
	asked, answer := make(chan struct{}), make(chan struct{})
	slow := "http://" + testutil.TCPServer(test, func(conn net.Conn) {
		reader := bufio.NewReader(conn)
		if _, err := http.ReadRequest(reader); err != nil {
			return
		}
		close(asked)
		<-answer
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(conn, reader)
	})
	routed := func(route config.Route) config.Way {
		route.Match = config.Match{Kinds: map[string][]string{"port": {"80"}}}
		return config.Way{Routes: []config.Route{route}}
	}
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "p", Listen: ttLoopback(0), ForwardWay: "out"}},
		Ways:    []config.Way{testutil.Named("out", routed(config.Route{Hops: []config.Hop{{slow}}}))},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, status := connectThrough(test, app.ruleAddress("p")); status != http.StatusOK {
			test.Errorf("CONNECT = %d", status)
		}
	}()
	<-asked
	if err := app.set(test, func(conf *config.Config) {
		testutil.Put(&conf.Ways, "out", routed(config.Route{Action: config.ActionReject}))
	}); err != nil {
		test.Fatal(err)
	}
	close(answer)
	<-done
	rule := gather(test, app.metrics).Rules[0]
	if len(rule.Routes) != 0 || len(rule.Forward) != 0 {
		test.Fatalf("routes %+v and hops %+v counted, want none", rule.Routes, rule.Forward)
	}
	if len(rule.Connections) != 1 || rule.Connections[0].Route != nil || len(rule.Connections[0].Path) != 1 || rule.Connections[0].Path[0].URL != slow {
		test.Fatalf("connections %+v, want one through %s", rule.Connections, slow)
	}
}

// TestReloadReplacesTheProtocolsOfAProxy asks for a password from the next connection on, without listening anew.
func TestReloadReplacesTheProtocolsOfAProxy(test *testing.T) {
	proxyOf := func(username, password string) []config.Proxy {
		return []config.Proxy{{Name: "p", Listen: ttLoopback(0), ForwardWay: "out", Username: username, Password: password}}
	}
	app := newTestApp(test, &config.Config{Proxies: proxyOf("", ""), Ways: []config.Way{{Name: "out", Hops: []config.Hop{{exitProxy(test, "a")}}}}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	address := app.ruleAddress("p")
	conn, _ := tunnelThrough(test, address)
	if err := app.set(test, func(conf *config.Config) { conf.Proxies = proxyOf("u", "p") }); err != nil {
		test.Fatal(err)
	}
	if got := app.ruleAddress("p"); got != address {
		test.Fatalf("listens on %s, before on %s", got, address)
	}
	assertTunnelEcho(test, conn, conn, "still on\n")
	if _, status := connectThrough(test, address); status != http.StatusProxyAuthRequired {
		test.Fatalf("CONNECT without the password = %d", status)
	}
	if _, name := tunnelThrough(test, address, "Proxy-Authorization: Basic dTpw"); name != "a" {
		test.Fatalf("left by %s", name)
	}
}

// TestReloadKeepsTheConnectionsToTheServers changes, one after the other, what a proxy goes by but not its server: the one
// connection to that, which all that goes through it shares, stays.
func TestReloadKeepsTheConnectionsToTheServers(test *testing.T) {
	target := ttHTTPTarget(test)
	server := newTestApp(test, &config.Config{Proxies: []config.Proxy{{Name: "s", Listen: ttLoopback(0), Protocols: []config.Protocol{{Type: config.ProtocolSSH}}}}})
	if err := server.Reload(); err != nil {
		test.Fatal(err)
	}
	var connections atomic.Int32
	relay := testutil.TCPServer(test, func(conn net.Conn) {
		connections.Add(1)
		to, err := net.Dial("tcp", server.ruleAddress("s"))
		if err != nil {
			return
		}
		defer to.Close()
		go func() {
			io.Copy(to, conn)
			to.Close()
		}()
		io.Copy(conn, to)
	})
	zone := testutil.DNSZone(test, map[string][]netip.Addr{"app.bored.test": {netip.MustParseAddr("127.0.0.1")}})
	resolver := func(server string) config.DNS {
		return config.DNS{Default: "d", Resolvers: []config.Resolver{{Name: "d", Servers: []string{server}, Idle: config.Duration(3 * time.Second)}}}
	}
	hops := []config.Hop{{"ssh://" + relay}}
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "p", Listen: ttLoopback(0), ForwardWay: "out"}},
		Ways:    []config.Way{{Name: "out", Hops: hops, DNS: "d"}},
		DNS:     resolver("tcp://" + zone.TCP.String()),
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	address := app.ruleAddress("p")
	request := func(change string) {
		test.Helper()
		to := strings.Replace(target.URL, "127.0.0.1", "app.bored.test", 1)
		if code, err := requestThrough(test, &url.URL{Scheme: "http", Host: address}, to); err != nil || code != http.StatusOK {
			test.Fatalf("%s: request = %d, %v", change, code, err)
		}
		if n := connections.Load(); n != 1 {
			test.Fatalf("%s: %d connections to the server, want the first kept", change, n)
		}
	}
	request("at first")
	for _, change := range []struct {
		name   string
		change func(*config.Config)
	}{
		{"dns", func(conf *config.Config) {
			conf.DNS = resolver("udp://" + zone.UDP.String())
			conf.DNS.Resolvers[0].Direct = true
		}},
		{"no_proxy", func(conf *config.Config) { conf.NoProxy.List = []string{"direct.example"} }},
		{"udp", func(conf *config.Config) { conf.UDP.Mode = config.UDPModeDirect }},
		{"routes", func(conf *config.Config) {
			testutil.Put(&conf.Ways, "out", config.Way{Hops: hops, DNS: "d", Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"port": {"1"}}}, Action: config.ActionReject}}})
		}},
		{"dns.fake_ip", func(conf *config.Config) { conf.DNS.FakeIP.Enabled = true }},
	} {
		if err := app.set(test, change.change); err != nil {
			test.Fatal(err)
		}
		request(change.name)
	}
}

// TestAClientThatStaysLeavesByTheNewExit has one SSH connection to a proxy open a tunnel before a reload and one after: the
// second leaves by the new exit, though the connection is served as before.
func TestAClientThatStaysLeavesByTheNewExit(test *testing.T) {
	app := newTestApp(test, &config.Config{
		Proxies: []config.Proxy{{Name: "p", Listen: ttLoopback(0), ForwardWay: "out", Protocols: []config.Protocol{{Type: config.ProtocolSSH}}}},
		Ways:    []config.Way{{Name: "out", Hops: []config.Hop{{exitProxy(test, "a")}}}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	client, err := ssh.Dial("tcp", app.ruleAddress("p"), &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: ttWait})
	if err != nil {
		test.Fatal(err)
	}
	defer client.Close()
	open := func() (net.Conn, string) {
		test.Helper()
		conn, err := client.Dial("tcp", "192.0.2.80:80")
		if err != nil {
			test.Fatal(err)
		}
		return conn, readName(test, conn)
	}
	first, name := open()
	if name != "a" {
		test.Fatalf("left by %s", name)
	}
	next := exitProxy(test, "b")
	if err := app.set(test, func(conf *config.Config) { testutil.Put(&conf.Ways, "out", config.Way{Hops: []config.Hop{{next}}}) }); err != nil {
		test.Fatal(err)
	}
	if _, name := open(); name != "b" {
		test.Fatalf("left by %s after the reload, want b", name)
	}
	io.WriteString(first, "x")
	if got := readName(test, first); got != "x" {
		test.Fatalf("the first tunnel echoed %q", got)
	}
}

// TestATurnedOnCaptureEndsTheConnectionsOfBefore turns TPROXY on and off beside a proxy and a forward: they listen on, the
// connections whose sockets the capture would take end when it is turned on, and go on when it is turned off.
func TestATurnedOnCaptureEndsTheConnectionsOfBefore(test *testing.T) {
	target := startMultiEchoServer(test)
	fake := &capturetest.TProxy{}
	conf := &config.Config{
		Forwards: []config.Forward{{Name: "f", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}},
	}
	app := ttNewTPROXYApp(test, conf, fake)
	ttStart(test, app)
	address := app.ruleAddress("f")
	open := func() net.Conn {
		test.Helper()
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			test.Fatal(err)
		}
		test.Cleanup(func() { conn.Close() })
		assertTunnelEcho(test, conn, conn, "on\n")
		return conn
	}
	first := open()
	// A change of before leaves the connection to an earlier generation, which has to end as well.
	if err := app.set(test, func(conf *config.Config) {
		conf.Forwards[0].Forward = config.Address(strings.Replace(target.Addr().String(), "127.0.0.1", "localhost", 1))
	}); err != nil {
		test.Fatal(err)
	}
	second := open()
	if err := app.set(test, func(conf *config.Config) { conf.TPROXY.Enabled = true }); err != nil {
		test.Fatal(err)
	}
	assertTunnelClosed(test, first)
	assertTunnelClosed(test, second)
	ttWaitStatus(test, app, ttTPROXYRuns)
	third := open()
	if err := app.set(test, func(conf *config.Config) { conf.TPROXY.Enabled = false }); err != nil {
		test.Fatal(err)
	}
	ttWaitStatus(test, app, func(status entry.Status) bool { return !ttTPROXYRuns(status) })
	assertTunnelEcho(test, third, third, "still on\n")
	if got := app.ruleAddress("f"); got != address {
		test.Fatalf("listens on %s, before on %s", got, address)
	}
}

// TestReloadRestartsWhatListensElsewhere moves a forward to another port, which listens anew.
func TestReloadRestartsWhatListensElsewhere(test *testing.T) {
	target := startMultiEchoServer(test)
	forward := config.Forward{Name: "f", Listen: ttLoopback(0), Forward: config.Address(target.Addr().String())}
	app := newTestApp(test, &config.Config{Forwards: []config.Forward{forward}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	before := app.ruleAddress("f")
	port, address := ttFreePort(test)
	forward.Listen = ttLoopback(port)
	if err := app.set(test, func(conf *config.Config) { conf.Forwards = []config.Forward{forward} }); err != nil {
		test.Fatal(err)
	}
	assertListenerClosed(test, before)
	if got := app.ruleAddress("f"); got != address {
		test.Fatalf("listens on %s, want %s", got, address)
	}
}
