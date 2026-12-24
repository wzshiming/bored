package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, file, text string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRunFollowsTheFile runs a proxy, has the file change what runs, and follows it by the metrics.
func TestRunFollowsTheFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yaml")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	listener.Close()
	head := fmt.Sprintf("metrics: {listen: '127.0.0.1:%d'}\n", address.Port)
	write(t, file, head+"proxies:\n- {name: alpha, listen: '127.0.0.1:0'}\n")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloads, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- run(ctx, dir, file, reloads) }()
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	waitFor := func(wants ...string) {
		t.Helper()
		var text string
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			response, err := client.Get("http://" + address.String() + "/metrics")
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(response.Body)
			response.Body.Close()
			text = string(body)
			missing := false
			for _, want := range wants {
				missing = missing || !strings.Contains(text, want+"\n")
			}
			if !missing {
				return
			}
		}
		t.Fatalf("the metrics never held %q:\n%s", wants, text)
	}
	const taken, refused = "jumpway_config_last_reload_successful 1", "jumpway_config_last_reload_successful 0"
	waitFor(taken, `jumpway_rule_running{rule="alpha"} 1`)

	const running = "proxies:\n- {name: beta, listen: '127.0.0.1:0'}\nforwards:\n- {name: gamma, listen: '127.0.0.1:0', forward: '127.0.0.1:9'}\n"
	runs := []string{`jumpway_rule_running{rule="beta"} 1`, `jumpway_rule_running{rule="gamma"} 1`}
	write(t, file, head+running)
	reloads <- struct{}{}
	waitFor(append(runs, taken)...)

	// A file Validate refuses, and one with a key there is none of, leave what runs.
	for _, text := range []string{"proxies:\n- {name: alpha}\n", "proxies:\n- {name: alpha, listen: '127.0.0.1:0'}\ntray: false\n"} {
		write(t, file, head+text)
		reloads <- struct{}{}
		waitFor(append(runs, refused)...)
		write(t, file, head+running)
		reloads <- struct{}{}
		waitFor(append(runs, taken)...)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not end with its context")
	}
	if connection, err := net.DialTimeout("tcp", address.String(), time.Second); err == nil {
		connection.Close()
		t.Fatal("the metrics are still served")
	}
}

func TestRunRefusesAnInvalidFirstFile(t *testing.T) {
	for _, text := range []string{
		"proxies:\n- {name: alpha}\n",
		"proxies:\n- {name: alpha, listen: '127.0.0.1:0', forward_way: none}\n",
		"rules:\n  - {name: alpha, listen: {host: 127.0.0.1}}\n",
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, "config.yaml")
		write(t, file, text)
		if err := run(t.Context(), dir, file, nil); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("run of %q = %v, want it refused", text, err)
		}
	}
}
