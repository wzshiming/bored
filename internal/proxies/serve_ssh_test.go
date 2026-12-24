package proxies

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/listen"
	"github.com/wzshiming/bridge"
	"github.com/wzshiming/bridge/chain"
	bridgeconfig "github.com/wzshiming/bridge/config"
	_ "github.com/wzshiming/permuteproxy/protocols/sshproxy"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/tcpforward"
	"github.com/wzshiming/sshproxy"
)

func TestServeSSHRemoteBind(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	server, err := sshproxy.NewSimpleServer("ssh://u:p@127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server.Context = ctx
	var binds atomic.Int32
	server.ProxyListen = func(callCtx context.Context, network, address string) (net.Listener, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		listener, err := chain.Local.Listen(callCtx, network, net.JoinHostPort("127.0.0.1", port))
		if err == nil {
			binds.Add(1)
		}
		return listener, err
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var wrapped, accepted atomic.Int32
	proxyURL := server.ProxyURL()
	listenConfig, err := listen.NewConfig(ctx, chain.Local, []bridgeconfig.Node{{LB: []string{proxyURL}}}, func(index int, url string, dialer bridge.Dialer) bridge.Dialer {
		if index != 0 || url != proxyURL {
			t.Errorf("wrapped hop = (%d, %q), want (0, %q)", index, url, proxyURL)
		}
		wrapped.Add(1)
		return &countingListenDialer{Dialer: dialer, accepted: &accepted}
	})
	if err != nil {
		t.Fatal(err)
	}
	if count := wrapped.Load(); count != 0 {
		t.Fatalf("wrappers after construction = %d, want 0", count)
	}
	loopbackAddress := func(address net.Addr) string {
		t.Helper()
		_, port, err := net.SplitHostPort(address.String())
		if err != nil {
			t.Fatal(err)
		}
		return net.JoinHostPort("127.0.0.1", port)
	}
	checkResponse := func(t *testing.T, client *http.Client, address, want string) {
		t.Helper()
		response, err := client.Get(address)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || string(body) != want {
			t.Fatalf("GET %s = %d %q, want 200 %q", address, response.StatusCode, body, want)
		}
	}
	t.Run("http", func(t *testing.T) {
		listener, err := listenConfig.Listen(ctx, "tcp", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- http.Serve(listener, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				io.WriteString(writer, "remote-ok")
			}))
		}()
		t.Cleanup(func() {
			listener.Close()
			select {
			case err := <-done:
				if err == nil {
					t.Error("http.Serve returned nil after its listener closed")
				}
			case <-time.After(time.Second):
				t.Error("http.Serve did not stop after its remote listener closed")
			}
		})
		transport := &http.Transport{DisableKeepAlives: true}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: time.Second}
		checkResponse(t, client, "http://"+loopbackAddress(listener.Addr()), "remote-ok")
		if count := accepted.Load(); count != 1 {
			t.Errorf("accepted connections = %d, want 1", count)
		}
	})
	t.Run("proxy", func(t *testing.T) {
		proxyCtx, proxyCancel := context.WithCancel(ctx)
		defer proxyCancel()
		events := make(chan listen.Event, 4)
		done := make(chan error, 1)
		serve, err := New(proxyCtx, allProtocols(nil)[:4], chain.Local, nil)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			done <- listen.ServeConns(proxyCtx, func(callCtx context.Context) (net.Listener, error) {
				return listenConfig.Listen(callCtx, "tcp", "0.0.0.0:0")
			}, nil, serve, func(event listen.Event) {
				select {
				case events <- event:
				case <-proxyCtx.Done():
				}
			})
		}()
		t.Cleanup(func() {
			proxyCancel()
			select {
			case err := <-done:
				if err != proxyCtx.Err() || !errors.Is(err, context.Canceled) {
					t.Errorf("Serve() = %v, want context cancellation", err)
				}
			case <-time.After(time.Second):
				t.Error("Serve did not stop after canceling its remote listener")
			}
		})
		var address string
		select {
		case event := <-events:
			if event.Err != nil || event.Addr == nil {
				t.Fatalf("first remote proxy event = %v, want listening address", event)
			}
			address = loopbackAddress(event.Addr)
		case <-time.After(time.Second):
			t.Fatal("Serve did not report a remotely bound proxy address")
		}
		target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			io.WriteString(writer, "remote-proxy-ok")
		}))
		t.Cleanup(target.Close)
		proxyURL := &url.URL{Scheme: "http", Host: address}
		transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
		t.Cleanup(transport.CloseIdleConnections)
		client := &http.Client{Transport: transport, Timeout: time.Second}
		checkResponse(t, client, target.URL, "remote-proxy-ok")
	})
	if count := binds.Load(); count != 2 {
		t.Errorf("SSH server binds = %d, want 2", count)
	}
	if count := wrapped.Load(); count != 1 {
		t.Errorf("SSH wrappers = %d, want 1", count)
	}
	if count := accepted.Load(); count != 2 {
		t.Errorf("accepted connections = %d, want 2", count)
	}
}

type countingListenDialer struct {
	bridge.Dialer
	accepted *atomic.Int32
}

func (dialer *countingListenDialer) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	listener, err := dialer.Dialer.(bridge.ListenConfig).Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &countingListener{Listener: listener, accepted: dialer.accepted}, nil
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int32
}

func (listener *countingListener) Accept() (net.Conn, error) {
	conn, err := listener.Listener.Accept()
	if err == nil {
		listener.accepted.Add(1)
	}
	return conn, err
}
