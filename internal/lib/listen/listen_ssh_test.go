package listen

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bridge/chain"
	bridgeconfig "github.com/wzshiming/bridge/config"
	"github.com/wzshiming/permuteproxy"
	_ "github.com/wzshiming/sshd/directtcp"
	_ "github.com/wzshiming/sshd/tcpforward"
	"github.com/wzshiming/sshproxy"
)

// An SSH hop over layers binds as a plain one does: the remote entry of a rule may be ssh+tls://.
func TestNewConfigSSHOverLayers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	uri := "ssh+tls://user:pass@" + testutil.ReservePort(t) + "?tls_self_signed=true&tls_skip_verify=true"
	server, err := permuteproxy.NewServer(uri)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx) }()
	t.Cleanup(func() {
		server.Close()
		<-done
	})
	listenConfig, err := NewConfig(ctx, chain.Local, []bridgeconfig.Node{{LB: []string{uri}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var listener net.Listener
	for listener == nil {
		listener, err = listenConfig.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			select {
			case <-ctx.Done():
				t.Fatalf("listen through %s: %v", uri, err)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case remote := <-accepted:
		remote.Close()
	case <-ctx.Done():
		t.Fatal("the remote listener accepted nothing")
	}
}

type closableListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *closableListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, conn)
		l.mu.Unlock()
	}
	return conn, err
}

func (l *closableListener) closeConns() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.conns {
		conn.Close()
	}
}

// A remote listener must report the loss of its SSH connection and close without hanging (x/crypto < 0.55 spun forever).
func TestSSHRemoteListenerSurvivesConnectionLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepting := &closableListener{Listener: raw}
	server, err := sshproxy.NewSimpleServer("ssh://u:p@" + raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = accepting
	server.Context = ctx
	server.ProxyListen = func(callCtx context.Context, network, address string) (net.Listener, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return chain.Local.Listen(callCtx, network, net.JoinHostPort("127.0.0.1", port))
	}
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	listenConfig, err := NewConfig(ctx, chain.Local, []bridgeconfig.Node{{LB: []string{server.ProxyURL()}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := listenConfig.Listen(ctx, "tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan error, 1)
	go func() {
		_, err := listener.Accept()
		accepted <- err
	}()
	accepting.closeConns()
	select {
	case err := <-accepted:
		if err == nil {
			t.Fatal("Accept returned a connection after the SSH connection was closed")
		}
	case <-ctx.Done():
		t.Fatal("Accept did not return after the SSH connection was closed")
	}
	closed := make(chan struct{})
	go func() {
		listener.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("Close hung after the SSH connection was closed")
	}
}
