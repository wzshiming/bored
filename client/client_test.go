package client_test

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored"
	"github.com/wzshiming/bored/client"
	"github.com/wzshiming/bored/config"
	"gopkg.in/yaml.v3"
)

// socketDir is a directory whose path is short enough for that of a unix socket, which t.TempDir may exceed on macOS.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bored")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// start runs conf in dir until the test ends.
func start(t *testing.T, dir string, conf *config.Config) {
	t.Helper()
	data, err := yaml.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	runtime, err := bored.Start(bored.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Stop)
}

func newClient(t *testing.T, address config.Address, token string) *client.Client {
	t.Helper()
	c, err := client.New(address, token)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func wantCode(t *testing.T, what string, err error, code int) {
	t.Helper()
	var told *client.Error
	if !errors.As(err, &told) || told.Code != code || told.Message == "" {
		t.Errorf("%s = %v, want an Error of %d", what, err, code)
	}
}

func freeAddress(t *testing.T) config.Address {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return config.Address(listener.Addr().String())
}

// TestClient asks a runtime all there is, at a unix socket and at a port.
func TestClient(t *testing.T) {
	for _, network := range []string{"unix", "tcp"} {
		t.Run(network, func(t *testing.T) {
			dir := socketDir(t)
			listen, address := config.Address("unix://./api.sock"), config.Address("unix://"+filepath.Join(dir, "api.sock"))
			if network == "tcp" {
				listen = freeAddress(t)
				address = listen
			}
			testClient(t, dir, listen, address)
		})
	}
}

func testClient(t *testing.T, dir string, listen, address config.Address) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			connection, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, _ = io.Copy(connection, connection)
			}()
		}
	}()
	hosts := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hosts, []byte("10.0.0.2 nas.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start(t, dir, &config.Config{
		Admin:    config.Admin{API: config.API{Endpoint: config.Endpoint{Listen: listen}, Token: "secret", Endpoints: config.AllEndpoints}},
		Forwards: []config.Forward{{Name: "echo", Listen: "127.0.0.1:0", Forward: config.Address(target.Addr().String())}},
		Servers:  []config.Server{{Name: "hk", URLs: config.Hop{"socks5://user:secret@hk.example:1080"}}},
		Lists:    []config.List{{Name: "ads", Entries: []string{"ads.example"}}},
		DNS:      config.DNS{Resolvers: []config.Resolver{{Name: "lan", HostsFiles: []config.HostsFile{{File: hosts}}}}},
	})
	ctx, c := t.Context(), newClient(t, address, "secret")

	_, err = newClient(t, address, "").Status(ctx)
	wantCode(t, "Status without the token", err, http.StatusUnauthorized)
	status, err := c.Status(ctx)
	if err != nil || len(status.Rules) != 1 || status.Rules[0].Name != "echo" || status.Rules[0].Kind != client.KindForward || !status.Rules[0].Running {
		t.Fatalf("Status = %+v, %v, want the forward alone", status, err)
	}

	connection, err := net.Dial("tcp", status.Rules[0].Address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := connection.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(connection, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	connections, err := c.Connections(ctx, "echo")
	if err != nil || len(connections) != 1 || connections[0].Rule != "echo" || connections[0].Started.IsZero() {
		t.Fatalf("Connections = %+v, %v, want the one that is open", connections, err)
	}
	if none, err := c.Connections(ctx, "a&b"); err != nil || len(none) != 0 {
		t.Errorf("Connections of another rule = %+v, %v", none, err)
	}
	if err := c.Reset(ctx); err != nil {
		t.Errorf("Reset = %v", err)
	}
	if err := c.Disconnect(ctx, connections[0].ID); err != nil {
		t.Errorf("Disconnect = %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, connection); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the connection is still open")
	}
	wantCode(t, "Disconnect of none", c.Disconnect(ctx, 1<<63), http.StatusNotFound)

	match := func(kind, value string) config.Match { return config.Match{Kinds: map[string][]string{kind: {value}}} }
	trace, err := c.Trace(ctx, client.TraceRequest{Address: "x.example", Routes: []config.Route{
		{Match: match("list", "ads"), Action: config.ActionReject}, {Match: match("domain", "x.example"), Action: config.ActionDirect},
	}})
	if err != nil || !slices.Equal(trace.Path, []int{1}) || trace.Domain != "x.example" || trace.Port != 443 {
		t.Errorf("Trace = %+v, %v, want the second route", trace, err)
	}
	_, err = c.Trace(ctx, client.TraceRequest{Way: "gone", Address: "x.example"})
	wantCode(t, "Trace of no way", err, http.StatusNotFound)

	if servers, err := c.Servers(ctx); err != nil || !slices.Equal(servers, []client.Server{{Name: "hk", Section: "servers"}}) {
		t.Errorf("Servers = %+v, %v", servers, err)
	}
	if state, err := c.GeoIP(ctx); err != nil || state != (client.GeoIP{State: client.GeoIPIdle}) {
		t.Errorf("GeoIP = %+v, %v, want nothing looked up", state, err)
	}
	// None is public, which downloads nothing.
	located, err := c.Locate(ctx, client.LocateRequest{Addresses: []string{"127.0.0.1", "x.example"}})
	if want := map[string]client.Located{
		"127.0.0.1": {Status: client.LocatedFound, IP: "127.0.0.1", Location: client.Location{Private: true}},
	}; err != nil || !reflect.DeepEqual(located, want) {
		t.Errorf("Locate = %+v, %v, want %+v", located, err, want)
	}
	_, err = c.Locate(ctx, client.LocateRequest{Addresses: make([]string, 513)})
	wantCode(t, "Locate of too many", err, http.StatusBadRequest)

	if lists, err := c.Lists(ctx); err != nil || len(lists) != 1 || lists[0].Name != "ads" || lists[0].Entries != 1 {
		t.Errorf("Lists = %+v, %v", lists, err)
	}
	if err := c.RefreshList(ctx, "ads"); err != nil {
		t.Errorf("RefreshList = %v", err)
	}
	wantCode(t, "RefreshList of none", c.RefreshList(ctx, "a/b"), http.StatusNotFound)
	if err := os.WriteFile(hosts, []byte("10.0.0.2 nas.lan\n10.0.0.3 tv.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.RefreshHostsFiles(ctx, "lan"); err != nil {
		t.Errorf("RefreshHostsFiles = %v", err)
	}
	if files, err := c.HostsFiles(ctx); err != nil || len(files) != 1 || files[0].Name != "lan" || files[0].Entries != 2 || len(files[0].Sources) != 1 || files[0].Sources[0].Updated.IsZero() {
		t.Errorf("HostsFiles = %+v, %v, want those read again", files, err)
	}
}

func TestClientOfAnEndpointThatIsOff(t *testing.T) {
	dir := socketDir(t)
	start(t, dir, &config.Config{Admin: config.Admin{API: config.API{
		Endpoint: config.Endpoint{Listen: "unix://./api.sock"}, Endpoints: []string{config.EndpointStatus},
	}}})
	c := newClient(t, config.Address("unix://"+filepath.Join(dir, "api.sock")), "")
	if status, err := c.Status(t.Context()); err != nil || len(status.Rules) != 0 {
		t.Errorf("Status = %+v, %v", status, err)
	}
	_, err := c.Lists(t.Context())
	wantCode(t, "Lists", err, http.StatusNotFound)
}

func TestNewRefusesWhatIsNoAddress(t *testing.T) {
	for _, address := range []config.Address{"", "unix://", "virtual://a", "127.0.0.1", "http://127.0.0.1:80"} {
		if _, err := client.New(address, ""); err == nil {
			t.Errorf("New(%q) took it", address)
		}
	}
}

func TestClientMetrics(t *testing.T) {
	address := freeAddress(t)
	conf := config.Default()
	conf.Proxies = []config.Proxy{{Name: "main", Listen: "127.0.0.1:0"}}
	conf.Admin.Metrics.Listen = address
	start(t, t.TempDir(), conf)
	c := newClient(t, address, "")
	if text, err := c.Metrics(t.Context()); err != nil || !strings.Contains(string(text), "go_goroutines") {
		t.Errorf("Metrics() = %s, %v", text, err)
	}
	text, err := c.Metrics(t.Context(), "bored_rule_running")
	if err != nil || strings.Count(string(text), "# TYPE") != 1 || !strings.Contains(string(text), `bored_rule_running{rule="main"} 1`) {
		t.Errorf("Metrics() of one family = %s, %v", text, err)
	}
	// What serves no metrics, such as the API, answers that there is none.
	api := freeAddress(t)
	conf = config.Default()
	conf.Admin.API = config.API{Endpoint: config.Endpoint{Listen: api}, Endpoints: []string{"status"}}
	start(t, t.TempDir(), conf)
	_, err = newClient(t, api, "").Metrics(t.Context())
	wantCode(t, "Metrics() of the API", err, http.StatusNotFound)
}

// TestClientOfOneAddress asks the API and the metrics that share a unix socket.
func TestClientOfOneAddress(t *testing.T) {
	dir := socketDir(t)
	start(t, dir, &config.Config{Admin: config.Admin{
		API:     config.API{Endpoint: config.Endpoint{Listen: "unix://./admin.sock"}, Endpoints: []string{config.EndpointStatus}},
		Metrics: config.Endpoint{Listen: "unix://./admin.sock"},
	}})
	c := newClient(t, config.Address("unix://"+filepath.Join(dir, "admin.sock")), "")
	if _, err := c.Status(t.Context()); err != nil {
		t.Errorf("Status() = %v", err)
	}
	if text, err := c.Metrics(t.Context()); err != nil || !strings.Contains(string(text), "go_goroutines") {
		t.Errorf("Metrics() = %s, %v", text, err)
	}
}
