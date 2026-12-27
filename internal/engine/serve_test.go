package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/socks5"
)

// freeAddress is an address of loopback nothing listens on.
func freeAddress(t *testing.T) config.Address {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return config.Address(listener.Addr().String())
}

func dials(address config.Address) bool {
	connection, err := net.Dial("tcp", address.String())
	if err == nil {
		connection.Close()
	}
	return err == nil
}

// TestMetricsAreServedWhereTheConfigTells moves them, hands their address to a proxy and turns them off.
func TestMetricsAreServedWhereTheConfigTells(t *testing.T) {
	first, second := freeAddress(t), freeAddress(t)
	app := newTestApp(t, &config.Config{})
	apply := func(metrics config.Endpoint, listen config.Address) {
		t.Helper()
		ttSaveAndReload(t, app, &config.Config{Admin: config.Admin{Metrics: metrics}, Proxies: []config.Proxy{{Name: "a", Listen: listen}}})
	}
	at := func(address config.Address) config.Endpoint { return config.Endpoint{Listen: address} }
	apply(at(first), ttLoopback(0))
	response, err := http.Get("http://" + first.String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %s", response.Status)
	}
	apply(at(second), first)
	if !dials(first) || !dials(second) {
		t.Fatal("the proxy or the metrics do not listen after the move")
	}
	for name, off := range map[string]config.Endpoint{"without an address": {}, "with enabled false": {Enabled: new(false), Listen: second}} {
		apply(at(second), first)
		if !dials(second) {
			t.Fatal("the metrics are not served again")
		}
		apply(off, first)
		if dials(second) {
			t.Fatalf("the metrics are served %s", name)
		}
	}
}

// TestAPIIsServedWhereTheConfigTells asks it as another program does, with the token and without.
func TestAPIIsServedWhereTheConfigTells(t *testing.T) {
	address := freeAddress(t)
	app := newTestApp(t, &config.Config{})
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsFile, []byte("10.0.0.2 nas.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := &config.Config{
		Admin:   config.Admin{API: config.API{Endpoint: config.Endpoint{Listen: address}, Token: "secret", Endpoints: config.AllEndpoints}},
		Proxies: []config.Proxy{{Name: "a", Listen: ttLoopback(0), ForwardWay: "filtered"}},
		Ways: []config.Way{{Name: "filtered",
			Routes: []config.Route{{Match: config.Match{Kinds: map[string][]string{"domain": {"blocked.example"}}}, Action: config.ActionReject}},
		}},
		Lists: []config.List{{Name: "ads", Entries: []string{"ads.example"}}},
		DNS:   config.DNS{Resolvers: []config.Resolver{{Name: "lan", HostsFiles: []config.HostsFile{{File: hostsFile}}}}},
	}
	ttSaveAndReload(t, app, conf)
	do := func(method, path, token, body string) (int, string) {
		t.Helper()
		request, err := http.NewRequest(method, "http://"+address.String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		content, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(content)
	}
	for _, token := range []string{"", "wrong"} {
		if code, _ := do(http.MethodGet, "/apis/status", token, ""); code != http.StatusUnauthorized {
			t.Fatalf("status with the token %q = %d", token, code)
		}
	}
	if code, body := do(http.MethodGet, "/apis/status", "secret", ""); code != http.StatusOK || !strings.Contains(body, `"a"`) {
		t.Fatalf("status = %d %s", code, body)
	}
	for body, want := range map[string]int{
		`{"way":"filtered","address":"blocked.example:443"}`: http.StatusOK,
		`{"way":"gone","address":"x.example:443"}`:           http.StatusNotFound,
	} {
		if code, answer := do(http.MethodPost, "/apis/routes/trace", "secret", body); code != want {
			t.Fatalf("trace %s = %d %s, want %d", body, code, answer, want)
		}
	}
	// The names of the fields of a request, and of its answer, are those the API tells.
	body := `{"routes":[{"match":{"protocol":["quic"]},"action":"direct"}],"address":"x.example:443","network":"udp","protocol":"quic"}`
	want := `{"path":[0],"network":"udp","protocol":"quic","domain":"x.example","port":443}`
	if code, answer := do(http.MethodPost, "/apis/routes/trace", "secret", body); code != http.StatusOK || strings.TrimSpace(answer) != want {
		t.Fatalf("trace %s = %d %s, want %s", body, code, answer, want)
	}
	for path, name := range map[string]string{"/apis/lists": "ads", "/apis/hosts-files": "lan"} {
		var told []struct {
			Name    string `json:"name"`
			Entries int    `json:"entries"`
		}
		code, answer := do(http.MethodGet, path, "secret", "")
		if err := json.Unmarshal([]byte(answer), &told); err != nil || code != http.StatusOK || len(told) != 1 || told[0].Name != name || told[0].Entries != 1 {
			t.Fatalf("%s = %d %s, want %s alone, of one entry", path, code, answer, name)
		}
	}

	// They are read again when asked, those of a name there is none of are not found.
	if err := os.WriteFile(hostsFile, []byte("10.0.0.2 nas.lan\n10.0.0.3 tv.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		"/apis/hosts-files/lan/refresh": http.StatusNoContent, "/apis/hosts-files/ads/refresh": http.StatusNotFound,
		"/apis/lists/ads/refresh": http.StatusNoContent, "/apis/lists/lan/refresh": http.StatusNotFound,
	} {
		if code, answer := do(http.MethodPost, path, "secret", ""); code != want {
			t.Fatalf("%s = %d %s, want %d", path, code, answer, want)
		}
	}
	if _, answer := do(http.MethodGet, "/apis/hosts-files", "secret", ""); !strings.Contains(answer, `"entries":2`) {
		t.Fatalf("the hosts files read again = %s, want two entries", answer)
	}

	// A connection through the proxy is told, and closed when asked.
	echo := startEchoServer(t)
	connection, err := socks5.NewDialer("socks5://" + app.Status().Rules[0].Address)
	if err != nil {
		t.Fatal(err)
	}
	client, err := connection.DialContext(t.Context(), "tcp", echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	// Once it is back, none of it is under way.
	if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	var open []struct {
		ID   uint64 `json:"id"`
		Rule string `json:"rule"`
	}
	for deadline := time.Now().Add(5 * time.Second); len(open) == 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		_, body := do(http.MethodGet, "/apis/connections?rule=a", "secret", "")
		if err := json.Unmarshal([]byte(body), &open); err != nil {
			t.Fatal(err)
		}
	}
	if len(open) != 1 || open[0].Rule != "a" {
		t.Fatalf("connections = %+v", open)
	}
	if code, body := do(http.MethodPost, "/apis/stats/reset", "secret", ""); code != http.StatusNoContent {
		t.Fatalf("reset = %d %s", code, body)
	}
	if _, body := do(http.MethodGet, "/apis/connections", "secret", ""); !strings.Contains(body, `"up":0,"down":0`) {
		t.Fatalf("the connection after the reset = %s, want it without traffic", body)
	}
	path := "/apis/connections/" + strconv.FormatUint(open[0].ID, 10)
	if code, body := do(http.MethodDelete, path, "secret", ""); code != http.StatusNoContent {
		t.Fatalf("disconnect = %d %s", code, body)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, client); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("the connection is still open")
	}

	// An endpoint no longer named is off, and a new token takes the place of the one before.
	changed := *conf
	changed.Admin.API.Endpoints = []string{config.EndpointLists}
	ttSaveAndReload(t, app, &changed)
	if code, _ := do(http.MethodGet, "/apis/status", "secret", ""); code != http.StatusNotFound {
		t.Fatalf("an endpoint that is off = %d", code)
	}
	if code, _ := do(http.MethodGet, "/apis/lists", "secret", ""); code != http.StatusOK {
		t.Fatalf("the endpoint left on = %d", code)
	}
	changed.Admin.API.Token = "other"
	ttSaveAndReload(t, app, &changed)
	if code, _ := do(http.MethodGet, "/apis/status", "secret", ""); code != http.StatusUnauthorized {
		t.Fatalf("the token before is still taken: %d", code)
	}
}

// TestApplyFileRefusesWhatIsNotValid keeps what runs.
func TestApplyFileRefusesWhatIsNotValid(t *testing.T) {
	app := newTestApp(t, &config.Config{})
	file := filepath.Join(t.TempDir(), "config.yaml")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("proxies:\n- {name: a, listen: '127.0.0.1:0'}\n")
	if err := app.ApplyFile(file); err != nil {
		t.Fatal(err)
	}
	before := app.Status().Rules
	if len(before) != 1 || before[0].Name != "a" || !before[0].Running {
		t.Fatalf("status = %+v, want the proxy a alone", before)
	}
	for _, text := range []string{"proxies: [", "proxies:\n- {name: a, listen: '127.0.0.1:0', forward_way: gone}\n", "rules: []\n"} {
		write(text)
		if err := app.ApplyFile(file); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), file) {
			t.Errorf("ApplyFile of %q = %v, want ErrRefused with the file", text, err)
		}
	}
	if err := app.ApplyFile(file + ".gone"); !errors.Is(err, ErrRefused) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("ApplyFile of no file = %v", err)
	}
	if after := app.Status().Rules; !slices.Equal(after, before) {
		t.Fatalf("status = %+v after what was refused, want %+v", after, before)
	}
}
