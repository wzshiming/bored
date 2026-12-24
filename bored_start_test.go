package bored

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// lines is a log that several goroutines write.
type lines struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// TestStartReloadStop runs a configuration in this process: it serves, takes what changes, keeps what runs when the file
// is refused, logs to the handler it was given, and lets go of its port once stopped.
func TestStartReloadStop(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			conn, err := target.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "hello")
			conn.Close()
		}
	}()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	free.Close()
	dir := t.TempDir()
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	serves := func() bool {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			return false
		}
		defer conn.Close()
		answer, _ := io.ReadAll(conn)
		return string(answer) == "hello"
	}
	out := &lines{}
	options := Options{Dir: dir, Log: slog.NewTextHandler(out, nil)}
	write("proxies: [{name: none}]\n")
	if _, err := Start(options); err == nil {
		t.Fatal("a configuration that is not valid started")
	}
	forward := "forwards: [{name: hello, listen: '" + address + "', forward: '" + target.Addr().String() + "'}]\n"
	write(forward)
	runtime, err := Start(options)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Stop()
	if !serves() {
		t.Fatal("the forward does not serve")
	}
	write(forward + "tray: true\n")
	if err := runtime.Reload(); err == nil || !serves() {
		t.Fatalf("a refused reload = %v, or it stopped what ran", err)
	}
	write("{}\n")
	if err := runtime.Reload(); err != nil || serves() {
		t.Fatalf("the reload = %v, or the forward taken out still serves", err)
	}
	write(forward)
	if err := runtime.Reload(); err != nil || !serves() {
		t.Fatalf("the reload = %v, or the forward does not serve", err)
	}
	runtime.Stop()
	runtime.Stop()
	if serves() {
		t.Fatal("the forward serves once stopped")
	}
	if !strings.Contains(out.String(), "hello") {
		t.Fatalf("logged %q, want the forward told of", out)
	}
}
