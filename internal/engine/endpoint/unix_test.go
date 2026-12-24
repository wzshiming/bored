package endpoint

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wzshiming/bored/config"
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

// A unix socket is served to its user alone, and gone once it is not served any more.
func TestServerServesAUnixSocket(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "a.sock")
	s := Server{Dir: dir}
	t.Cleanup(s.Stop)
	at := config.Endpoint{Listen: "unix://./a.sock"}
	if err := s.Serve("test", at, "", http.NotFoundHandler); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("the socket has the mode %o, want 600", mode)
	}
	connection, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()

	other := Server{Dir: dir}
	t.Cleanup(other.Stop)
	if err := other.Serve("other", at, "", http.NotFoundHandler); err == nil {
		t.Error("another server took the socket over")
	}
	if connection, err = net.Dial("unix", path); err != nil {
		t.Fatalf("the socket is no longer served: %v", err)
	}
	connection.Close()

	s.Release(config.Endpoint{})
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
	if err := other.Serve("other", at, "", http.NotFoundHandler); err != nil {
		t.Errorf("Serve at a socket that was given free = %v", err)
	}
}

// The socket a killed process left is taken over, and another file is kept.
func TestServerTakesOverAStaleSocketAlone(t *testing.T) {
	dir := socketDir(t)
	path := filepath.Join(dir, "a.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	listener.Close()
	var s Server
	t.Cleanup(s.Stop)
	if err := s.Serve("test", config.Endpoint{Listen: config.Address("unix://" + path)}, "", http.NotFoundHandler); err != nil {
		t.Fatalf("Serve at a stale socket = %v", err)
	}

	file := filepath.Join(dir, "notes")
	if err := os.WriteFile(file, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	var other Server
	t.Cleanup(other.Stop)
	if err := other.Serve("test", config.Endpoint{Listen: config.Address("unix://" + file)}, "", http.NotFoundHandler); err == nil {
		t.Error("it is served at a file")
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "kept" {
		t.Errorf("the file holds %q, %v", data, err)
	}
}
