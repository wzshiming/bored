//go:build e2e && (darwin || linux || windows)

package e2e

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"github.com/wzshiming/bored/internal/sections"
	"gopkg.in/yaml.v3"
)

// ttPerfProgram is a transparent proxy the performance is measured of, JumpWay among them: a binary that runs in a
// process of its own, with administrator privileges, and sends every flow it captures through the same SOCKS5 proxy on
// loopback. Each runs with its own defaults but for what it captures, which is the targets of the test alone, see
// ttPerfCaptured: the rest of the machine's traffic, such as that of a CI runner with its server, goes on as before.
type ttPerfProgram struct {
	name, path string
	// command returns how to run variant with its files under dir, forwarding everything to proxy; the TUN takes an
	// IPv6 address as well with ipv6, as the system cannot give it one without IPv6.
	command func(t *testing.T, dir string, variant ttPerfVariant, proxy string, ipv6 bool) ttPerfCommand
}

// ttPerfCommand is how to run a program: its args, and ready, unless nil, which tells why it does not capture yet.
type ttPerfCommand struct {
	args  []string
	ready func() error
}

// ttPerfPrograms returns the headless runtime of JumpWay, bored, see ttBored, and the programs it is compared with that are given,
// sing-box and mihomo, built with gVisor, at JUMPWAY_E2E_PERF_SINGBOX and JUMPWAY_E2E_PERF_MIHOMO.
func ttPerfPrograms() (jumpway *ttPerfProgram, others []*ttPerfProgram) {
	jumpway = &ttPerfProgram{name: "jumpway", path: ttBored, command: ttPerfJumpWay}
	if path := os.Getenv("JUMPWAY_E2E_PERF_SINGBOX"); path != "" {
		others = append(others, &ttPerfProgram{name: "sing-box", path: path, command: ttPerfSingBox})
	}
	if path := os.Getenv("JUMPWAY_E2E_PERF_MIHOMO"); path != "" {
		others = append(others, &ttPerfProgram{name: "mihomo", path: path, command: ttPerfMihomo})
	}
	return jumpway, others
}

// ttPerfCaptured are the targets of the test, the only destinations a program captures: the IPv6 one with ipv6 alone.
func ttPerfCaptured(ipv6 bool) []string {
	captured := []string{ttE2EUDPTarget4.IP.String() + "/32"}
	if ipv6 {
		captured = append(captured, ttE2EUDPTarget6.IP.String()+"/128")
	}
	return captured
}

// ttPerfJumpWayRules are defaults, the default rules of a capture, with those that capture everything narrowed to the
// set perf of the captured targets, and without those that capture the DNS queries to every server.
func ttPerfJumpWayRules(defaults []string) []string {
	var rules []string
	for _, rule := range defaults {
		switch rule {
		case "tcp", "udp":
			rule += "->@perf"
		case "tcp->53", "udp->53":
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

// ttPerfJumpWay runs the headless runtime of JumpWay alone, with the captures of variant by one way. It is ready
// once they run, as its metrics tell: the first of two would otherwise answer for both.
func ttPerfJumpWay(t *testing.T, dir string, variant ttPerfVariant, proxy string, ipv6 bool) ttPerfCommand {
	metricsAt := ttFreeAddresses(t, 1)[0]

	captured := []config.NetworkSet{{Name: "perf", Networks: ttPerfCaptured(ipv6)}}
	conf := &config.Config{
		Ways:    []config.Way{{Name: "perf", Hops: []config.Hop{{"socks5://" + proxy}}}},
		Metrics: config.Endpoint{Listen: config.Address(metricsAt)},
	}
	conf.TUN = config.TUN{
		Enabled: variant.on.tun, ForwardWay: "perf", Stack: variant.stack,
		Rules: ttPerfJumpWayRules(config.Default().TUN.Rules), Sets: captured,
	}
	conf.TPROXY = config.TPROXY{
		Enabled: variant.on.tproxy, ForwardWay: "perf", Backend: variant.backend,
		Rules: ttPerfJumpWayRules(config.Default().TPROXY.Rules), Sets: captured,
	}
	data, err := yaml.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	file := ttPerfWriteConfig(t, dir, "config.yaml", string(data))

	return ttPerfCommand{
		args: []string{"-d", dir, "-f", file},
		ready: func() error {
			response, err := ttAPI.Get("http://" + metricsAt + "/metrics")
			if err != nil {
				return err
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				return err
			}
			text := string(body)
			for _, capture := range []struct {
				name string
				on   bool
			}{{sections.EntryTUN, variant.on.tun}, {sections.EntryTPROXY, variant.on.tproxy}} {
				// The label of its own name is what it runs on, empty until it is up.
				info := regexp.MustCompile(`(?m)^jumpway_rule_info\{.*\brule="` + capture.name + `".*\b` + capture.name + `="[^"]+".*\} 1$`)
				running := strings.Contains(text, "jumpway_rule_running{rule=\""+capture.name+"\"} 1\n") && info.MatchString(text)
				if running != capture.on {
					return fmt.Errorf("%s runs: %v, want %v", capture.name, running, capture.on)
				}
			}
			return nil
		},
	}
}

func ttPerfSingBox(t *testing.T, dir string, variant ttPerfVariant, proxy string, ipv6 bool) ttPerfCommand {
	host, port, _ := net.SplitHostPort(proxy)
	addresses := `"172.19.0.1/30"`
	if ipv6 {
		addresses += `, "fdfe:dcba:9876::1/126"`
	}
	file := ttPerfWriteConfig(t, dir, "sing-box.json", fmt.Sprintf(`{
  "log": {"level": "warn"},
  "inbounds": [{"type": "tun", "tag": "tun", "address": [%s], "auto_route": true, "route_address": [%s], "stack": %q}],
  "outbounds": [{"type": "socks", "tag": "proxy", "server": %q, "server_port": %s, "version": "5"}],
  "route": {"final": "proxy"}
}`, addresses, ttPerfQuotedList(ttPerfCaptured(ipv6)), variant.stack, host, port))
	return ttPerfCommand{args: []string{"run", "-c", file}}
}

func ttPerfMihomo(t *testing.T, dir string, variant ttPerfVariant, proxy string, ipv6 bool) ttPerfCommand {
	host, port, _ := net.SplitHostPort(proxy)
	inet6 := "\n  inet6-address: []"
	if ipv6 {
		inet6 = ""
	}
	file := ttPerfWriteConfig(t, dir, "config.yaml", fmt.Sprintf(`log-level: warning
ipv6: %t
tun:
  enable: true
  stack: %s
  auto-route: true
  route-address: [%s]
  auto-detect-interface: false%s
proxies:
  - {name: up, type: socks5, server: %s, port: %s, udp: true}
rules:
  - MATCH,up
`, ipv6, variant.stack, ttPerfQuotedList(ttPerfCaptured(ipv6)), inet6, host, port))
	return ttPerfCommand{args: []string{"-d", dir, "-f", file}}
}

func ttPerfQuotedList(values []string) string {
	return `"` + strings.Join(values, `", "`) + `"`
}

func ttPerfWriteConfig(t *testing.T, dir, name, content string) string {
	t.Helper()
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

// ttPerfStart runs the program of variant, forwarding everything to proxy, until the test ends, and waits until it is
// ready; ttPerfMeasure waits for its capture to answer. It returns the process, to measure what it uses.
func ttPerfStart(t *testing.T, variant ttPerfVariant, proxy string) int {
	t.Helper()
	dir := t.TempDir()
	command := variant.program.command(t, dir, variant, proxy, ttE2EHasRoute("udp6", ttE2EUDPTarget6))
	process, err := ttStartProcess(variant.program.path, dir, command.args...)
	if err != nil {
		t.Fatalf("start %s: %v", variant, err)
	}
	t.Cleanup(func() {
		if runtime.GOOS == "windows" && variant.program.path != ttBored {
			process.kill()
		} else if err := process.stop(15 * time.Second); err != nil {
			t.Errorf("stop %s: %v", variant, err)
		}
		if text := process.out.String(); text != "" {
			t.Logf("%s output:\n%s", variant, text)
		}
		// Its routes go with its TUN; give the system a moment before the next variant adds its own.
		time.Sleep(time.Second)
	})
	deadline := time.Now().Add(60 * time.Second)
	for command.ready != nil {
		err := command.ready()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited 60s for %s: %v", variant, err)
		}
		select {
		case <-process.exited:
			t.Fatalf("%s exited: %v", variant, process.err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Logf("%s runs, pid %d", variant, process.cmd.Process.Pid)
	return process.cmd.Process.Pid
}

// ttPerfUsage is what a program uses while it is measured: its processor time, in user and system mode, and its
// resident memory. What the kernel does for it outside its process, such as the filtering of packets, is not in it.
type ttPerfUsage struct {
	pid int
	// idle is the resident memory before the load, in bytes, zero until ttPerfUsage.settled.
	idle uint64
}

// ttPerfMemoryInterval is how often the resident memory is read for its peak: on macOS each takes a run of ps.
const ttPerfMemoryInterval = 250 * time.Millisecond

// cpu is the processor time the program has used, in seconds, zero for the baseline.
func (u *ttPerfUsage) cpu() (float64, error) {
	if u == nil {
		return 0, nil
	}
	seconds, _, err := ttPerfReadUsage(u.pid)
	return seconds, err
}

// memory is the resident memory of the program, in bytes.
func (u *ttPerfUsage) memory() (uint64, error) {
	_, resident, err := ttPerfReadUsage(u.pid)
	return resident, err
}

// settled takes the memory of the program that answers, but has carried nothing yet; once, whatever the family.
func (u *ttPerfUsage) settled() (err error) {
	if u == nil || u.idle != 0 {
		return nil
	}
	u.idle, err = u.memory()
	return err
}

// watchMemory reads the memory of the program until stop is called, which returns its peak.
func (u *ttPerfUsage) watchMemory() (stop func() uint64) {
	if u == nil {
		return func() uint64 { return 0 }
	}
	quit, done := make(chan struct{}), make(chan struct{})
	var peak uint64
	go func() {
		defer close(done)
		ticker := time.NewTicker(ttPerfMemoryInterval)
		defer ticker.Stop()
		for {
			if memory, err := u.memory(); err == nil {
				peak = max(peak, memory)
			}
			select {
			case <-quit:
				return
			case <-ticker.C:
			}
		}
	}()
	return sync.OnceValue(func() uint64 {
		close(quit)
		<-done
		return peak
	})
}
