//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"context"
	"errors"
	"flag"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/sections"
	"github.com/wzshiming/tproxy/bypass"
)

// ttE2ETPROXYGate skips unless JUMPWAY_TPROXY_E2E=1, the test runs privileged and -test.run names TestE2E, so no run ever prompts to elevate.
func ttE2ETPROXYGate(t *testing.T) {
	t.Helper()
	if os.Getenv("JUMPWAY_TPROXY_E2E") != "1" {
		t.Skip("changes the host's packet filter rules; set JUMPWAY_TPROXY_E2E=1 to run")
	}
	if !ttE2EPrivileged() {
		t.Skip("needs root or an elevated process, as the TPROXY capture bored runs does")
	}
	if run := flag.Lookup("test.run"); run == nil || !strings.Contains(run.Value.String(), "TestE2E") {
		t.Skip("runs only when -test.run names the TestE2E tests")
	}
}

// ttE2ETPROXYApp starts an app of conf, whose TPROXY, once it is on, is the real capture, and logs the routes when the test fails.
func ttE2ETPROXYApp(t *testing.T, conf *config.Config) *testApp {
	t.Helper()
	app := startApp(t, conf, 3*time.Minute)
	// Runs before the app stops, so a failure shows the state the capture left.
	t.Cleanup(func() {
		if t.Failed() {
			ttE2ELogRoutes(t)
		}
	})
	return app
}

func TestE2ETPROXYCaptureThroughRule(t *testing.T) {
	ttE2ETPROXYGate(t)
	// Other captured TCP of the runner is forwarded on out of the capture, so only the test target echoes.
	hop := ttStartE2EHop(t, bypass.NewDialer(), ttE2ETarget4)
	// Registered after the hop, so the app and its capture stop before the hop closes.
	app := ttE2ETPROXYApp(t, captureConf("http://"+hop.addr))

	t.Run("P1 no capture before TPROXY is on", func(t *testing.T) {
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 2*time.Second)
		if n := hop.count(ttE2ETarget4); n != 0 {
			t.Fatalf("hop CONNECTs to %s before turning TPROXY on = %d, want 0", ttE2ETarget4, n)
		}
	})

	app.capture(t, captures{tproxy: true})

	t.Run("P2 tcp4 through the way", func(t *testing.T) {
		ttE2EEchoViaHop(t, hop, ttE2ETarget4, "ping-tproxy-v4")
	})
	t.Run("P2 TPROXY counts the captured flows", func(t *testing.T) {
		app.waitCounted(t, sections.EntryTPROXY)
	})
	t.Run("P3 bypass dialer escapes the capture", func(t *testing.T) {
		before := hop.count(ttE2ETarget4)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := bypass.NewDialer().DialContext(ctx, "tcp", ttE2ETarget4)
		if err == nil {
			conn.Close()
		}
		t.Logf("bypass dial %s: %v", ttE2ETarget4, err)
		if after := hop.count(ttE2ETarget4); after != before {
			t.Fatalf("hop CONNECTs to %s went %d -> %d on a bypass dial, want it unchanged", ttE2ETarget4, before, after)
		}
	})

	t.Run("P3b a probe sent as another process is captured", func(t *testing.T) { ttE2EProbes(t, app, hop, true) })

	app.capture(t, captures{})
	t.Run("P3c a probe sent as another process leaves directly", func(t *testing.T) { ttE2EProbes(t, app, hop, false) })
	t.Run("P4 no capture after TPROXY is off", func(t *testing.T) {
		before := hop.count(ttE2ETarget4)
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 2*time.Second)
		if after := hop.count(ttE2ETarget4); after != before {
			t.Fatalf("hop CONNECTs to %s went %d -> %d after turning TPROXY off, want it unchanged", ttE2ETarget4, before, after)
		}
	})
}

func TestE2ETPROXYUDPThroughRule(t *testing.T) {
	ttE2ETPROXYGate(t)
	// The runner's own TCP is forwarded on out of the capture; its foreign UDP is dropped.
	proxy := ttStartE2ESOCKS5(t, bypass.NewDialer(), ttE2EUDPTarget4, ttE2EUDPTarget4Other)
	conf := captureConf("socks5://" + proxy.addr)
	passed := ttE2EListenUDP(t, "udp4")
	ttE2EPassFrom(conf, passed)
	// Registered after the proxy, so the app and its capture stop before the proxy closes.
	app := ttE2ETPROXYApp(t, conf)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("on failure, proxy saw %s", proxy.summary())
		}
	})

	t.Run("Q1 no UDP capture before TPROXY is on", func(t *testing.T) {
		ttE2EUDPSendAndDrop("udp4", ttE2EUDPTarget4, 2*time.Second)
		if n := proxy.count(ttE2EUDPTarget4); n != 0 {
			t.Fatalf("proxy datagrams to %s before turning TPROXY on = %d, want 0; proxy saw %s", ttE2EUDPTarget4, n, proxy.summary())
		}
	})

	app.capture(t, captures{tproxy: true})

	t.Run("Q2 udp4 through one association, full cone", func(t *testing.T) {
		conn := ttE2EListenUDP(t, "udp4")
		ttE2EUDPEchoViaProxy(t, proxy, conn, ttE2EUDPTarget4, "udp-tproxy-v4")
		ttE2EUDPEchoViaProxy(t, proxy, conn, ttE2EUDPTarget4Other, "udp-tproxy-v4-other")
		first, other := proxy.associationsOf(ttE2EUDPTarget4), proxy.associationsOf(ttE2EUDPTarget4Other)
		if len(first) != 1 || !slices.Equal(first, other) {
			t.Fatalf("associations carrying %s = %v and %s = %v, want the same single one; proxy saw %s", ttE2EUDPTarget4, first, ttE2EUDPTarget4Other, other, proxy.summary())
		}
		t.Logf("proxy saw %s", proxy.summary())
	})

	t.Run("Q2a a probe sent as another process is captured", func(t *testing.T) {
		// The test is another process than bored: a socket of its own that names no family.
		conn := ttE2EListenUDP(t, "udp")
		ttE2EUDPEchoViaProxy(t, proxy, conn, ttE2EUDPTarget4, "udp-tproxy-probe")
	})

	t.Run("Q2b a source port the rules let through leaves out of the way", func(t *testing.T) { ttE2EUDPPassed(t, proxy, passed) })

	app.capture(t, captures{})
	t.Run("Q3 no UDP capture after TPROXY is off", func(t *testing.T) {
		before := proxy.count(ttE2EUDPTarget4)
		ttE2EUDPSendAndDrop("udp4", ttE2EUDPTarget4, 2*time.Second)
		if after := proxy.count(ttE2EUDPTarget4); after != before {
			t.Fatalf("proxy datagrams to %s went %d -> %d after turning TPROXY off, want it unchanged; proxy saw %s", ttE2EUDPTarget4, before, after, proxy.summary())
		}
	})
}

func TestE2ETPROXYRefusesTheDisabledFamilyAtOnce(t *testing.T) {
	ttE2ETPROXYGate(t)
	hop := ttStartE2EHop(t, bypass.NewDialer(), ttE2ETarget4)
	// With ip.ipv4 off, a captured IPv4 connection is refused rather than dialed through the way;
	// the runner has no IPv6 to test the usual case, IPv6 kept out, with.
	conf := captureConf("http://" + hop.addr)
	conf.IP.IPv4.Enabled = new(false)
	app := ttE2ETPROXYApp(t, conf)
	app.capture(t, captures{tproxy: true})

	conn, err := net.DialTimeout("tcp", ttE2ETarget4, 5*time.Second)
	if err == nil {
		defer conn.Close()
		// The packet filter answers the handshake; the refusal is the reset that follows at once.
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Read(make([]byte, 1))
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a captured IPv4 connection got %v, want it refused at once", err)
	}
	t.Logf("captured IPv4 connection: %v", err)
	if n := hop.count(ttE2ETarget4); n != 0 {
		t.Fatalf("hop CONNECTs to %s = %d, want none", ttE2ETarget4, n)
	}
}
