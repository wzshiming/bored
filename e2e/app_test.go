//go:build e2e && (darwin || linux || windows)

// Package e2e tests bored from the outside, as the command it is, with the captures of the system: the tests
// run the program BORED names, or build it, in a process of its own. They are built with the tag e2e, need administrator
// privileges, and change the routes and the packet filter of the machine while they run.
package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/entry"
	"github.com/wzshiming/bored/internal/lib/testutil"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/socks5"
	"gopkg.in/yaml.v3"

	// The hops of the test proxies, which the configuration is checked with before bored reads it.
	_ "github.com/wzshiming/permuteproxy/protocols/all"
)

// ttEntry names the proxy and the way of the configuration of every test, see captureConf.
const ttEntry = "e2e"

// ttDirect names the proxy without a way startApp adds, whose connections leave this machine out of the captures.
const ttDirect = "direct"

// captures are the captures a test runs: the TUN, TPROXY or both, or neither.
type captures struct{ tun, tproxy bool }

// ttCaptures are the captures alone and side by side, each a run of the tests that run with every one of them.
var ttCaptures = []captures{{tun: true}, {tproxy: true}, {tun: true, tproxy: true}}

// String names them, as the runs of the tests are.
func (c captures) String() string {
	switch c {
	case captures{tun: true}:
		return sections.EntryTUN
	case captures{tproxy: true}:
		return sections.EntryTPROXY
	case captures{tun: true, tproxy: true}:
		return sections.EntryTUN + "+" + sections.EntryTPROXY
	}
	return "none"
}

// testApp is bored run in a process of its own: it keeps the configuration, turns the
// captures on and off in it by the file and a reload, and reads the state from the API and the counts from the metrics.
type testApp struct {
	*ttProcess
	// dir is the directory of its files, the configuration among them.
	dir string
	// conf is the configuration as YAML, of which load returns a value of its own each time.
	conf []byte
	// apiAt and metricsAt are where it serves the API and the metrics, and direct dials by its proxy without a way, from
	// this machine and out of the captures.
	apiAt, metricsAt string
	direct           *socks5.Dialer
}

// ttAPI asks the API and the metrics, on loopback.
var ttAPI = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

// startApp runs bored of conf until the test ends, or for watchdog at most, and waits for its proxies to run: those of
// conf, and one without a way, ttDirect. What it logged is shown when the test fails.
func startApp(t *testing.T, conf *config.Config, watchdog time.Duration) *testApp {
	t.Helper()
	// Each keeps its port while a capture that is turned on or off restarts the proxies.
	free := ttFreeAddresses(t, 3)
	app := &testApp{dir: t.TempDir(), apiAt: free[0], metricsAt: free[1]}
	conf.Admin.API = config.API{Endpoint: config.Endpoint{Listen: config.Address(app.apiAt)}, Endpoints: []string{config.EndpointStatus}}
	conf.Admin.Metrics = config.Endpoint{Listen: config.Address(app.metricsAt)}
	testutil.Put(&conf.Proxies, ttDirect, config.Proxy{Listen: config.Address(free[2]), Protocols: []config.Protocol{{Type: config.ProtocolSOCKS5}}})
	var err error
	if app.direct, err = socks5.NewDialer("socks5://" + free[2]); err != nil {
		t.Fatal(err)
	}
	app.store(t, conf)
	if app.ttProcess, err = ttStartProcess(ttBored, app.dir, "-d", app.dir); err != nil {
		t.Fatalf("start bored: %v", err)
	}
	// Ending it ends its captures, which removes their routes and rules: before go test gives up on the test as well, which
	// runs no cleanup.
	if deadline, ok := t.Deadline(); ok {
		watchdog = max(min(watchdog, time.Until(deadline)-15*time.Second), 0)
	}
	guard := time.AfterFunc(watchdog, func() { app.interrupt() })
	t.Cleanup(func() {
		guard.Stop()
		if err := app.stop(30 * time.Second); err != nil {
			t.Errorf("stop bored: %v", err)
		} else if app.err != nil {
			// A panic, or with -race a data race.
			t.Errorf("bored exited: %v", app.err)
		}
		if t.Failed() {
			t.Logf("bored logged:\n%s", app.out.String())
		}
	})
	app.wait(t, captures{})
	return app
}

// store makes conf the configuration, in the file bored reads.
func (app *testApp) store(t *testing.T, conf *config.Config) {
	t.Helper()
	data, err := yaml.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	app.conf = data
	// A file that is refused would leave the one before running.
	if err := sections.Validate(app.load(t)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app.dir, "config.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (app *testApp) load(t *testing.T) *config.Config {
	t.Helper()
	conf, err := config.Parse(app.conf)
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

// capture has the captures of on run, and no other, and waits until they do.
func (app *testApp) capture(t *testing.T, on captures) {
	t.Helper()
	conf := app.load(t)
	conf.TUN.Enabled, conf.TPROXY.Enabled = on.tun, on.tproxy
	app.store(t, conf)
	if out, err := exec.Command(ttBored, "-reload", strconv.Itoa(app.cmd.Process.Pid)).CombinedOutput(); err != nil {
		t.Fatalf("reload for the captures %s: %v\n%s", on, err, out)
	}
	app.wait(t, on)
}

// get returns what bored answers with at url.
func (app *testApp) get(url string) ([]byte, error) {
	response, err := ttAPI.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err == nil && response.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %s: %s", url, response.Status, body)
	}
	return body, err
}

// status is the state of the proxies and the captures.
func (app *testApp) status() (status entry.Status, err error) {
	body, err := app.get("http://" + app.apiAt + "/apis/status")
	if err == nil {
		err = json.Unmarshal(body, &status)
	}
	return status, err
}

// wait polls for up to 60s until the proxies and the captures of on run, and no other capture does, failing early once
// one of them stopped with an error. A capture that was turned off is among the status until it stopped.
func (app *testApp) wait(t *testing.T, on captures) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case <-app.exited:
			t.Fatalf("waiting for the captures %s, bored exited: %v", on, app.err)
		default:
		}
		// It serves the API a moment after it starts.
		status, err := app.status()
		// Where each runs, for those that run.
		running := map[string]string{}
		for _, rule := range status.Rules {
			if !rule.Running {
				// The direct proxy listens on the port it had before it restarted, which may take it more than one attempt.
				if rule.Error != "" && rule.Name != ttDirect {
					t.Fatalf("waiting for the captures %s, %s stopped: %s", on, rule.Name, rule.Error)
				}
				continue
			}
			switch rule.Kind {
			case entry.KindTUN:
				running[rule.Name] = rule.Tun
			case entry.KindTPROXY:
				running[rule.Name] = rule.TProxy
			default:
				running[rule.Name] = rule.Address
			}
		}
		want := 2
		for _, capture := range []bool{on.tun, on.tproxy} {
			if capture {
				want++
			}
		}
		if err == nil && len(status.Rules) == want && running[ttEntry] != "" && running[ttDirect] != "" &&
			(running[sections.EntryTUN] != "") == on.tun && (running[sections.EntryTPROXY] != "") == on.tproxy {
			t.Logf("captures %s: TUN %q and TPROXY %q run", on, running[sections.EntryTUN], running[sections.EntryTPROXY])
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 60s for the captures %s; status %+v, %v", on, status, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// address is where the proxy called name listens.
func (app *testApp) address(t *testing.T, name string) string {
	t.Helper()
	status, err := app.status()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range status.Rules {
		if rule.Name == name && rule.Running {
			return rule.Address
		}
	}
	t.Fatalf("the proxy %s does not run; status %+v", name, status)
	return ""
}

// ttCounts are the connections a proxy or a capture took, and the bytes both ways.
type ttCounts struct{ total, up, down float64 }

// ttCountLine is a line of the metrics that ttCounts are read from.
var ttCountLine = regexp.MustCompile(`(?m)^bored_rule_(connections_total|bytes_total)\{(?:direction="(up|down)",)?rule="([^"]+)"\} (\S+)$`)

// counts are those of the proxies and the captures, by name.
func (app *testApp) counts(t *testing.T) map[string]ttCounts {
	t.Helper()
	body, err := app.get("http://" + app.metricsAt + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]ttCounts{}
	for _, line := range ttCountLine.FindAllStringSubmatch(string(body), -1) {
		count, err := strconv.ParseFloat(line[4], 64)
		if err != nil {
			t.Fatalf("%s: %v", line[0], err)
		}
		of := counts[line[3]]
		switch line[2] {
		case "up":
			of.up = count
		case "down":
			of.down = count
		default:
			of.total = count
		}
		counts[line[3]] = of
	}
	return counts
}

// waitCounted polls for up to 10s until the statistics of the capture called name hold the flows it took, with bytes both ways,
// and fails if the proxy beside it, which nothing connects to, counts any.
func (app *testApp) waitCounted(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		counts := app.counts(t)
		if proxy, ok := counts[ttEntry]; !ok || proxy.total != 0 {
			t.Fatalf("the statistics of the proxy = %+v, given %v, want none of what %s captures", proxy, ok, name)
		}
		if own := counts[name]; own.total >= 1 && own.up > 0 && own.down > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the statistics of %s after the echoes = %+v, want a total of at least 1 and bytes both ways", name, counts[name])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// captureConf is the configuration of a way through server, the URL of a proxy server, which both captures, off until
// testApp.capture turns them on, and an HTTP and SOCKS5 proxy on a free port of 127.0.0.1 go out by.
func captureConf(server string) *config.Config {
	return &config.Config{
		Proxies: []config.Proxy{{Name: ttEntry, Listen: "127.0.0.1:0", Protocols: []config.Protocol{{Type: config.ProtocolHTTP}, {Type: config.ProtocolSOCKS5}}, ForwardWay: ttEntry}},
		Ways:    []config.Way{{Name: ttEntry, Hops: []config.Hop{{server}}}},
		TUN:     config.TUN{ForwardWay: ttEntry},
		TPROXY:  config.TPROXY{ForwardWay: ttEntry},
	}
}

// ttE2EEscape dials out of the captures of the app it holds, once it holds one, by its proxy without a way: the
// machine's own traffic a capture takes, such as that of the CI runner, goes on working instead of being refused, which
// has its programs retry by the hundred and, on Windows, run out of the ports of loopback. The test proxies start before
// the app, whose configuration names them.
type ttE2EEscape struct{ app atomic.Pointer[testApp] }

func (e *ttE2EEscape) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	app := e.app.Load()
	if app == nil {
		return nil, errors.New("the test proxy reaches nothing before the app runs")
	}
	return app.direct.DialContext(ctx, network, address)
}
