package engine

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
)

// TestListenerConnectionsAreRoutedByWhatTheySend checks a runtime that runs: a request through its proxy listener, as
// SOCKS5 and as an HTTP proxy, to an address goes on through the hop of the route that matches its protocol and
// Host.
func TestListenerConnectionsAreRoutedByWhatTheySend(test *testing.T) {
	for _, scheme := range []string{"socks5", "http"} {
		test.Run(scheme, func(test *testing.T) { testListenerRoutedByWhatItSends(test, scheme) })
	}
}

func testListenerRoutedByWhatItSends(test *testing.T, scheme string) {
	envShuntSetenv(test, "", "")
	target := ttHTTPTarget(test)
	exitPort, exit := ttFreePort(test)
	conf := &config.Config{
		Proxies: []config.Proxy{{Name: "auto", Listen: ttLoopback(0), ForwardWay: "auto"}, testutil.Named("exit", ttHTTPProxy(exitPort, ""))},
		Ways: []config.Way{{Name: "auto", Routes: []config.Route{
			{Match: config.Match{Kinds: map[string][]string{"protocol": {"http"}, "domain": {"via.example"}}}, Hops: routeHops("http://" + exit)},
			{Match: routeMatch("protocol", "http"), Action: config.ActionReject},
		}}},
	}
	app := newTestApp(test, conf)
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	proxyURL := &url.URL{Scheme: scheme, Host: app.ruleAddress("auto")}
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		test.Fatal(err)
	}
	// A plain request to an HTTP proxy names its target by its Host: the tunnel of CONNECT names the address alone,
	// as one for HTTPS does.
	get := func(host string) (int, error) {
		if scheme == "http" {
			return getThroughConnect(proxyURL.Host, targetURL.Host, host)
		}
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		defer client.CloseIdleConnections()
		request, err := http.NewRequest("GET", target.URL, nil)
		if err != nil {
			return 0, err
		}
		request.Host = host
		response, err := client.Do(request)
		if err != nil {
			return 0, err
		}
		response.Body.Close()
		return response.StatusCode, nil
	}
	exitDials := func() int64 { return routeStats(test, app.Engine, "exit").Stats.Dials }
	// The client names the address alone: the Host it sends tells the route.
	if status, err := get("via.example:" + targetURL.Port()); err != nil || status != 200 {
		test.Fatalf("request with the Host of the route = %d, %v, want 200", status, err)
	}
	if dials := exitDials(); dials != 1 {
		test.Fatalf("the proxy exit dialled %d times, want once, for the request its Host routed through it", dials)
	}
	if status, err := get("other.example"); err == nil {
		test.Fatalf("request of another Host = %d, want it refused by the route of its protocol", status)
	}
	if dials := exitDials(); dials != 1 {
		test.Fatalf("the proxy exit dialled %d times, want the refused request to dial nothing", dials)
	}
}

// getThroughConnect requests / of host from address through the tunnel the HTTP proxy at proxy opens with CONNECT.
func getThroughConnect(proxy, address, host string) (int, error) {
	conn, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "CONNECT "+address+" HTTP/1.1\r\nHost: "+address+"\r\n\r\n"); err != nil {
		return 0, err
	}
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return 0, err
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		return response.StatusCode, errors.New("CONNECT " + response.Status)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return 0, err
	}
	response, err = http.ReadResponse(reader, nil)
	if err != nil {
		return 0, err
	}
	response.Body.Close()
	return response.StatusCode, nil
}
