package bored

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestStartErrors(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	address := taken.Addr().String()
	also, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer also.Close()
	start := func(text string) (*Runtime, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return Start(Options{Dir: dir, Log: slog.NewTextHandler(io.Discard, nil)})
	}

	if _, err := start("proxies:\n- {name: alpha}\n"); !errors.Is(err, ErrRefused) {
		t.Errorf("Start of what is not valid = %v, want ErrRefused", err)
	}

	for _, test := range []struct {
		text         string
		api, metrics bool
	}{
		{text: "proxies:\n- {name: alpha, listen: '127.0.0.1:0'}\n"},
		{text: "proxies:\n- {name: alpha, listen: '" + address + "'}\n"},
		{text: "admin: {metrics: {listen: '" + address + "'}}\n", metrics: true},
		{text: "admin: {api: {listen: '" + address + "', endpoints: [status]}}\n", api: true},
		{text: "admin: {metrics: {listen: '" + address + "'}, api: {listen: '" + also.Addr().String() + "', endpoints: [status]}}\n", api: true, metrics: true},
		{text: "admin: {metrics: {listen: '" + address + "'}, api: {listen: '" + address + "', endpoints: [status]}}\n", api: true, metrics: true},
	} {
		runtime, err := start(test.text)
		if err != nil {
			t.Fatalf("Start of %q: %v", test.text, err)
		}
		failed := runtime.StartError()
		runtime.Stop()
		if errors.Is(failed, ErrAPI) != test.api || errors.Is(failed, ErrMetrics) != test.metrics || errors.Is(failed, ErrRefused) {
			t.Errorf("StartError of %q = %v, want of the API %v, of the metrics %v", test.text, failed, test.api, test.metrics)
		}
		if started := failed == nil; started != (test.text == "proxies:\n- {name: alpha, listen: '127.0.0.1:0'}\n") {
			t.Errorf("StartError of %q = %v", test.text, failed)
		}
	}
}
