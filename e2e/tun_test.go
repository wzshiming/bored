//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"bufio"
	"context"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/lib/capture"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/bored/internal/tun"
	"github.com/wzshiming/netflow/netset"
	"github.com/wzshiming/tun/bypass"
)

const (
	ttE2ETarget4 = "1.1.1.1:443"
	ttE2ETarget6 = "[2606:4700:4700::1111]:443"
)

// ttE2EGate skips unless JUMPWAY_TUN_E2E=1, the test runs privileged and -test.run names TestE2E, so no run ever prompts to elevate.
func ttE2EGate(t *testing.T) {
	t.Helper()
	if os.Getenv("JUMPWAY_TUN_E2E") != "1" {
		t.Skip("changes the host's interfaces and routes; set JUMPWAY_TUN_E2E=1 to run")
	}
	if !ttE2EPrivileged() {
		t.Skip(ttE2ENotPrivileged)
	}
	if run := flag.Lookup("test.run"); run == nil || !strings.Contains(run.Value.String(), "TestE2E") {
		t.Skip("runs only when -test.run names the TestE2E tests")
	}
	// CreateTUN would write the interface name to the file this names.
	os.Unsetenv("WG_TUN_NAME_FILE")
}

func TestE2ETUNCaptureThroughRule(t *testing.T) {
	ttE2EGate(t)

	// Other captured traffic of the runner is forwarded on, out of the TUN, so only the test targets echo.
	forward := &ttE2EEscape{}
	hop := ttStartE2EHop(t, forward, ttE2ETarget4, ttE2ETarget6)

	// Registered after the hop, so the app and its TUN stop before the hop closes.
	app := startApp(t, captureConf("http://"+hop.addr), 3*time.Minute)
	forward.app.Store(app)

	t.Run("E1 no capture before the TUN is on", func(t *testing.T) {
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 2*time.Second)
		if n := hop.count(ttE2ETarget4); n != 0 {
			t.Fatalf("hop CONNECTs to %s before turning the TUN on = %d, want 0", ttE2ETarget4, n)
		}
	})

	app.capture(t, captures{tun: true})
	ttE2ELogRoutes(t)

	t.Run("E2 tcp4 through the way", func(t *testing.T) {
		ttE2EEchoViaHop(t, hop, ttE2ETarget4, "ping-v4")
	})
	t.Run("E2 tcp6 through the way", func(t *testing.T) {
		ttE2EEchoViaHop(t, hop, ttE2ETarget6, "ping-v6")
	})
	t.Run("E2 the TUN counts the captured flows", func(t *testing.T) {
		app.waitCounted(t, sections.EntryTUN)
	})

	t.Run("E3 bypass dialer escapes the TUN", func(t *testing.T) {
		before := hop.count(ttE2ETarget4)
		captured := tun.PlanOf(config.TUN{}, capture.Facts{}).Routes()
		d := bypass.NewDialer(func() netset.Prefixes { return captured })
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", ttE2ETarget4)
		if err == nil {
			conn.Close()
		}
		t.Logf("bypass dial %s: %v", ttE2ETarget4, err)
		if after := hop.count(ttE2ETarget4); after != before {
			t.Fatalf("hop CONNECTs to %s went %d -> %d on a bypass dial, want it unchanged", ttE2ETarget4, before, after)
		}
	})

	t.Run("E3b a probe sent as another process is captured", func(t *testing.T) { ttE2EProbes(t, app, hop, true) })

	app.capture(t, captures{})
	t.Run("E3c a probe sent as another process leaves directly", func(t *testing.T) { ttE2EProbes(t, app, hop, false) })
	t.Run("E4 no capture after the TUN is off", func(t *testing.T) {
		before := hop.count(ttE2ETarget4)
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 2*time.Second)
		if after := hop.count(ttE2ETarget4); after != before {
			t.Fatalf("hop CONNECTs to %s went %d -> %d after turning the TUN off, want it unchanged", ttE2ETarget4, before, after)
		}
	})
}

// ttE2EEchoViaHop dials address plainly, echoes payload, and checks the hop got exactly one CONNECT per successful dial to it.
func ttE2EEchoViaHop(t *testing.T, hop *ttE2EHop, address, payload string) {
	t.Helper()
	before := hop.count(address)
	var conn net.Conn
	attempts := 0
	// A fresh IPv6 address may stay tentative for a moment, which fails a dial at once.
	deadline := time.Now().Add(10 * time.Second)
	for {
		attempts++
		c, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err == nil {
			conn = c
			break
		}
		t.Logf("dial %s: %v", address, err)
		if time.Now().After(deadline) {
			t.Fatalf("dial %s through the TUN: %v", address, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write to %s: %v", address, err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read the echo from %s: %v; hop targets %q", address, err, hop.recorded())
	}
	if string(got) != payload {
		t.Fatalf("echo from %s = %q, want %q", address, got, payload)
	}
	n := hop.count(address) - before
	if n < 1 || (attempts == 1 && n != 1) || n > attempts {
		t.Fatalf("hop CONNECTs to %s = %d after %d dial attempts, want exactly one per reaching dial; hop targets %q", address, n, attempts, hop.recorded())
	}
}

// ttE2EDialAndDrop dials address and closes any connection; its outcome does not matter.
func ttE2EDialAndDrop(network, address string, timeout time.Duration) {
	if conn, err := net.DialTimeout(network, address, timeout); err == nil {
		conn.Close()
	}
}

// ttE2ELogRoutes logs the kernel's routes to the test targets.
func ttE2ELogRoutes(t *testing.T) {
	t.Helper()
	commands := [][]string{{"ip", "route", "get", "1.1.1.1"}, {"ip", "-6", "route", "get", "2606:4700:4700::1111"}}
	switch runtime.GOOS {
	case "darwin":
		commands = [][]string{{"route", "-n", "get", "1.1.1.1"}, {"route", "-n", "get", "-inet6", "2606:4700:4700::1111"}}
	case "windows":
		commands = [][]string{{"route", "print"}}
	}
	for _, args := range commands {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		t.Logf("%s (err %v):\n%s", strings.Join(args, " "), err, out)
	}
}

// ttE2EHop is a loopback HTTP CONNECT proxy recording every target; it echoes the echo targets and forwards the rest through forward.
type ttE2EHop struct {
	addr    string
	echo    []string
	forward ttE2EDialer

	mu      sync.Mutex
	targets []string
}

// ttE2EDialer dials what the test proxies forward, out of the capture.
type ttE2EDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

func ttStartE2EHop(t *testing.T, forward ttE2EDialer, echo ...string) *ttE2EHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on 127.0.0.1: %v", err)
	}
	hop := &ttE2EHop{addr: ln.Addr().String(), echo: echo, forward: forward}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				hop.handle(conn)
			}()
		}
	}()
	return hop
}

func (h *ttE2EHop) handle(conn net.Conn) {
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil || request.Method != http.MethodConnect {
		return
	}
	target := request.Host
	h.mu.Lock()
	h.targets = append(h.targets, target)
	h.mu.Unlock()
	if slices.Contains(h.echo, target) {
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		io.Copy(conn, reader)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	upstream, err := h.forward.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer upstream.Close()
	io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
	go func() {
		io.Copy(upstream, reader)
		upstream.Close()
	}()
	io.Copy(conn, upstream)
}

func (h *ttE2EHop) count(target string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, got := range h.targets {
		if got == target {
			n++
		}
	}
	return n
}

func (h *ttE2EHop) recorded() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.targets)
}

// ttE2EProbeDial dials target by dialer, and tells how often the hop was asked for it meanwhile.
func ttE2EProbeDial(t *testing.T, hop *ttE2EHop, name string, dialer ttE2EDialer, target string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	before := hop.count(target)
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err == nil {
		conn.Close()
	}
	t.Logf("probe %s to %s: %v", name, target, err)
	// The hop may be asked a little after the dial, which the capture answers itself.
	for deadline := time.Now().Add(2 * time.Second); hop.count(target) == before && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	return hop.count(target) - before
}

// ttE2EProbes checks that a probe sent as another process, which the test is one to bored, is captured or not as the
// traffic of one, and that a direct probe, by the proxy of bored without a way, never is.
func ttE2EProbes(t *testing.T, app *testApp, hop *ttE2EHop, captured bool) {
	t.Helper()
	if n := ttE2EProbeDial(t, hop, "as another process", &net.Dialer{}, ttE2ETarget4); (n > 0) != captured {
		t.Errorf("hop CONNECTs of a probe sent as another process = %d, want it captured: %v", n, captured)
	}
	before := app.counts(t)[ttDirect].total
	if n := ttE2EProbeDial(t, hop, "direct", app.direct, ttE2ETarget4); n != 0 {
		t.Errorf("hop CONNECTs of a direct probe = %d, want none", n)
	}
	// It may reach nothing, but has to have gone by bored.
	if after := app.counts(t)[ttDirect].total; after <= before {
		t.Errorf("the direct proxy took %v connections before the direct probe and %v after, want more", before, after)
	}
}
