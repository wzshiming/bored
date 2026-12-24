package engine

import (
	"bufio"
	"encoding/base64"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/lib/value"
)

func TestReloadVirtualEndpoints(test *testing.T) {
	target := startMultiEchoServer(test)
	app := newTestApp(test, &config.Config{Forwards: []config.Forward{
		{Name: "entry", Listen: ttLoopback(0), Forward: "virtual://x"},
		{Name: "exit", Listen: "virtual://x", Forward: config.Address(target.Addr().String())},
	}})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	if len(status.Rules) != 2 || !status.Rules[0].Running || !status.Rules[1].Running || status.Rules[1].Remote {
		test.Fatalf("unexpected status: %+v", status)
	}
	if status.Rules[0].Target != "virtual://x" || status.Rules[1].Address != "virtual://x" || status.Rules[1].Target != target.Addr().String() {
		test.Fatalf("virtual endpoints not displayed: %+v", status.Rules)
	}
	connection, err := net.DialTimeout("tcp", status.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer connection.Close()
	reader := bufio.NewReader(connection)
	payload := "through virtual\n"
	assertTunnelEcho(test, connection, reader, payload)
	client := connection.LocalAddr().String()
	snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
		if len(snapshot.Rules) != 2 || len(snapshot.Rules[0].Connections) != 1 || len(snapshot.Rules[1].Connections) != 1 {
			return false
		}
		return snapshot.Rules[0].Connections[0].Stats.Down == int64(len(payload)) && snapshot.Rules[1].Connections[0].Stats.Down == int64(len(payload))
	})
	entry, exit := snapshot.Rules[0].Connections[0], snapshot.Rules[1].Connections[0]
	if entry.Client != client || entry.Target != "virtual://x" || exit.Client != "virtual://x" || exit.Target != target.Addr().String() {
		test.Fatalf("entry = %+v, exit = %+v, want client %q and target %q", entry, exit, client, target.Addr().String())
	}
	if len(snapshot.Rules[0].Targets) != 1 || snapshot.Rules[0].Targets[0].Address != "virtual://x" || snapshot.Rules[0].Targets[0].Stats.Total != 1 {
		test.Fatalf("entry targets = %+v", snapshot.Rules[0].Targets)
	}
	enable := func(enabled bool) error {
		return app.set(test, func(conf *config.Config) {
			exit := value.Get(conf.Forwards, "exit")
			exit.Enabled = &enabled
			testutil.Put(&conf.Forwards, "exit", exit)
		})
	}
	if err := enable(false); err != nil {
		test.Fatal(err)
	}
	if status := app.Status(); len(status.Rules) != 1 || status.Rules[0].Name != "entry" || !status.Rules[0].Running {
		test.Fatalf("status after disabling exit: %+v", status)
	}
	if size, err := reader.Read(make([]byte, 1)); size != 0 || err == nil {
		test.Fatalf("Read after disabling exit = (%d, %v), want EOF or error", size, err)
	} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
		test.Fatalf("disabling exit did not release the connection: %v", err)
	}
	if err := enable(true); err != nil {
		test.Fatal(err)
	}
	if status := app.Status(); len(status.Rules) != 2 || !status.Rules[1].Running || status.Rules[1].Address != "virtual://x" {
		test.Fatalf("status after re-enabling exit: %+v", status)
	}
	again, err := net.DialTimeout("tcp", status.Rules[0].Address, time.Second)
	if err != nil {
		test.Fatal(err)
	}
	defer again.Close()
	assertTunnelEcho(test, again, again, "after re-enable\n")
}

func TestReloadVirtualProxyExit(test *testing.T) {
	target := startMultiEchoServer(test)
	app := newTestApp(test, &config.Config{
		Proxies:  []config.Proxy{{Name: "exit", Listen: "virtual://x", Username: "alice", Password: "test-secret"}},
		Forwards: []config.Forward{{Name: "entry", Listen: ttLoopback(0), Forward: "virtual://x"}},
	})
	if err := app.Reload(); err != nil {
		test.Fatal(err)
	}
	status := app.Status()
	exit := ttRule(status, "exit")
	if len(status.Rules) != 2 || !exit.Running || exit.Address != "virtual://x" || exit.Target != "" || exit.Remote {
		test.Fatalf("unexpected status: %+v", status)
	}
	for _, scenario := range []struct {
		name        string
		credentials string
		code        int
	}{
		{name: "auth-required", code: http.StatusProxyAuthRequired},
		{name: "auth-accepted", credentials: "alice:test-secret", code: http.StatusOK},
	} {
		test.Run(scenario.name, func(test *testing.T) {
			connection, err := net.DialTimeout("tcp", ttRule(status, "entry").Address, time.Second)
			if err != nil {
				test.Fatal(err)
			}
			defer connection.Close()
			if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				test.Fatal(err)
			}
			request, err := http.NewRequest(http.MethodConnect, "http://"+target.Addr().String(), nil)
			if err != nil {
				test.Fatal(err)
			}
			if scenario.credentials != "" {
				request.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(scenario.credentials)))
			}
			if err := request.Write(connection); err != nil {
				test.Fatal(err)
			}
			reader := bufio.NewReader(connection)
			response, err := http.ReadResponse(reader, request)
			if err != nil {
				test.Fatal(err)
			}
			if response.StatusCode != scenario.code {
				test.Fatalf("CONNECT response = %s, want %d", response.Status, scenario.code)
			}
			if scenario.code != http.StatusOK {
				return
			}
			payload := "proxied through virtual\n"
			assertTunnelEcho(test, connection, reader, payload)
			snapshot := waitForSnapshot(test, app, func(snapshot statistics) bool {
				return len(snapshot.Rules) == 2 && len(snapshot.Rules[0].Connections) == 1 && snapshot.Rules[0].Connections[0].Stats.Down == int64(len(payload))
			})
			live := snapshot.Rules[0].Connections[0]
			if snapshot.Rules[0].Name != "exit" || live.Client != "virtual://x" || live.Target != target.Addr().String() || live.Via != "" {
				test.Fatalf("exit connection = %+v, want client virtual://x and target %q", live, target.Addr().String())
			}
		})
	}
}
