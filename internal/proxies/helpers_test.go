package proxies

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/listen"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	"github.com/wzshiming/shadowsocks"
	"github.com/wzshiming/socks4"
	"github.com/wzshiming/socks5"
)

var testShadowsocksUser = url.UserPassword("aes-256-gcm", "s3cr3t")

// allProtocols are the default protocols with user's credentials plus Shadowsocks.
func allProtocols(user *url.Userinfo) []config.Protocol {
	password, _ := user.Password()
	return ServedProtocols(config.Proxy{Username: user.Username(), Password: password, Protocols: []config.Protocol{
		{Type: "http"}, {Type: "socks5"}, {Type: "socks4"}, {Type: "ssh"}, {Type: "ss", Cipher: "aes-256-gcm", Password: "s3cr3t"},
	}})
}

const udpTestWait = 5 * time.Second

func startSOCKS5Proxy(test *testing.T, dialer bridge.Dialer) string {
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		test.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serveListener(ctx, listener, dialer, []config.Protocol{{Type: "socks5"}}) }()
	test.Cleanup(func() {
		cancel()
		listener.Close()
		select {
		case <-done:
		case <-time.After(udpTestWait):
			test.Error("serveListener did not stop after closing its listener")
		}
	})
	return listener.Addr().String()
}

// startProxy serves protocols on a loopback listener and returns its address and a target answering "proxy-ok".
func startProxy(t *testing.T, protocols []config.Protocol) (address string, target *httptest.Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- serveListener(ctx, listener, chain.Local, protocols) }()
	t.Cleanup(func() {
		cancel()
		listener.Close()
		select {
		case err := <-done:
			if err == nil || !listen.IsClosedConnError(err) {
				t.Errorf("serveListener() = %v, want closed connection error", err)
			}
		case <-time.After(time.Second):
			t.Error("serveListener did not stop after closing its listener")
		}
	})
	target = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		io.WriteString(writer, "proxy-ok")
	}))
	t.Cleanup(target.Close)
	return listener.Addr().String(), target
}

// requestVia fetches target through the proxy URL; ok reports a 200 proxy-ok body, rejected a non-timeout failure.
func requestVia(t *testing.T, proxyURL *url.URL, target string) (ok, rejected bool) {
	t.Helper()
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	dialClient := func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { conn.Close() })
		return conn, conn.SetDeadline(time.Now().Add(2 * time.Second))
	}
	transport.DialContext = dialClient
	switch proxyURL.Scheme {
	case "socks5":
		proxy, err := socks5.NewDialer(proxyURL.String())
		if err != nil {
			t.Fatal(err)
		}
		proxy.ProxyDial = dialClient
		transport.Proxy, transport.DialContext = nil, proxy.DialContext
	case "socks4":
		proxy, err := socks4.NewDialer(proxyURL.String())
		if err != nil {
			t.Fatal(err)
		}
		proxy.ProxyDial = dialClient
		transport.Proxy, transport.DialContext = nil, proxy.DialContext
	case "ss":
		proxy, err := shadowsocks.NewDialer(proxyURL.String())
		if err != nil {
			t.Fatal(err)
		}
		proxy.ProxyDial = dialClient
		transport.Proxy, transport.DialContext = nil, proxy.DialContext
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get(target)
	if err != nil {
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			t.Fatalf("request through %s timed out instead of being rejected: %v", proxyURL.Redacted(), err)
		}
		return false, true
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode == http.StatusOK && string(body) == "proxy-ok" {
		return true, false
	}
	return false, response.StatusCode == http.StatusProxyAuthRequired
}

// serveListener serves protocols on listener, dialling with dialer, until it fails.
func serveListener(ctx context.Context, listener net.Listener, dialer bridge.Dialer, protocols []config.Protocol) error {
	serve, err := New(ctx, protocols, dialer, nil)
	if err != nil {
		return err
	}
	return listen.Accept(listener, serve)
}
