//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// ttE2ERefusingDialer refuses every dial: the proxy of the test counts the CONNECTs of the way, and reaches nothing.
type ttE2ERefusingDialer struct{}

func (ttE2ERefusingDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("the test proxy reaches nothing over TCP")
}

// ttE2ELogPacketFilter logs the rules and the counters of the packet filter, and its states of hosts, which tell
// whether the TPROXY capture took the traffic of the test.
func ttE2ELogPacketFilter(t *testing.T, hosts ...string) {
	t.Helper()
	var commands [][]string
	switch runtime.GOOS {
	case "darwin":
		commands = [][]string{
			{"pfctl", "-a", "tproxy", "-v", "-s", "rules"},
			{"pfctl", "-a", "tproxy", "-v", "-s", "nat"},
			{"pfctl", "-a", "tproxy6", "-v", "-s", "rules"},
			{"pfctl", "-a", "tproxy6", "-v", "-s", "nat"},
			{"pfctl", "-s", "states"},
		}
	case "linux":
		commands = [][]string{
			{"iptables", "-t", "nat", "-L", "-v", "-n"},
			{"ip6tables", "-t", "nat", "-L", "-v", "-n"},
			{"ip6tables", "-t", "mangle", "-L", "-v", "-n"},
		}
	default:
		return
	}
	for _, args := range commands {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		text := string(out)
		if args[len(args)-1] == "states" {
			var lines []string
			for line := range strings.SplitSeq(text, "\n") {
				for _, host := range hosts {
					if strings.Contains(line, host) {
						lines = append(lines, line)
						break
					}
				}
			}
			text = strings.Join(lines, "\n")
		}
		t.Logf("%s (err %v):\n%s", strings.Join(args, " "), err, text)
	}
}

// TestE2ETransparentAutoThroughRule runs both captures by one way: the TUN carries what the system routes into it, and
// TPROXY what leaves past it, both through the way, neither capturing the sockets of bored. The TUN has an IPv4
// address alone, and routes IPv4 alone, so that it runs where IPv6 is missing too.
func TestE2ETransparentAutoThroughRule(t *testing.T) {
	ttE2EGate(t)
	if os.Getenv("JUMPWAY_TPROXY_E2E") != "1" {
		t.Skip("changes the host's packet filter rules as well; set JUMPWAY_TPROXY_E2E=1 to run")
	}

	proxy := ttStartE2ESOCKS5(t, ttE2ERefusingDialer{}, ttE2EUDPTarget4, ttE2EUDPTarget4Other)
	conf := captureConf("socks5://" + proxy.addr)
	conf.TUN.Addresses = []string{"198.18.0.1/30"}
	ttE2EVariant(t, conf)

	// Registered after the proxy, so the app and its captures stop before the proxy closes.
	app := startApp(t, conf, 3*time.Minute)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("on failure, proxy saw %s", proxy.summary())
			ttE2ELogRoutes(t)
			ttE2ELogPacketFilter(t, "1.1.1.1")
		}
	})

	app.capture(t, captures{tun: true, tproxy: true})

	// Whichever capture takes it, the TCP goes through the way: what the packet filter lets through is captured by the TUN,
	// never let out past the proxy.
	t.Run("A1 tcp4 through the way", func(t *testing.T) {
		before := ttE2EConnects(proxy, ttE2ETarget4)
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 3*time.Second)
		deadline := time.Now().Add(10 * time.Second)
		for ttE2EConnects(proxy, ttE2ETarget4) == before {
			if time.Now().After(deadline) {
				t.Fatalf("no CONNECT to %s through the way; proxy saw %s", ttE2ETarget4, proxy.summary())
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	t.Run("A2 udp4 through one association, full cone", func(t *testing.T) {
		conn := ttE2EListenUDP(t, "udp4")
		ttE2EUDPEchoViaProxy(t, proxy, conn, ttE2EUDPTarget4, "udp-both-v4")
		ttE2EUDPEchoViaProxy(t, proxy, conn, ttE2EUDPTarget4Other, "udp-both-v4-other")
		first, other := proxy.associationsOf(ttE2EUDPTarget4), proxy.associationsOf(ttE2EUDPTarget4Other)
		if len(first) != 1 || !slices.Equal(first, other) {
			t.Fatalf("associations carrying %s = %v and %s = %v, want the same single one; proxy saw %s", ttE2EUDPTarget4, first, ttE2EUDPTarget4Other, other, proxy.summary())
		}
	})

	app.capture(t, captures{})
	t.Run("A3 no capture after turning both off", func(t *testing.T) {
		before := ttE2EConnects(proxy, ttE2ETarget4)
		ttE2EDialAndDrop("tcp", ttE2ETarget4, 2*time.Second)
		before4 := proxy.count(ttE2EUDPTarget4)
		ttE2EUDPSendAndDrop("udp4", ttE2EUDPTarget4, 2*time.Second)
		if ttE2EConnects(proxy, ttE2ETarget4) != before || proxy.count(ttE2EUDPTarget4) != before4 {
			t.Fatalf("traffic still went through the way once both captures are off; proxy saw %s", proxy.summary())
		}
	})
}
