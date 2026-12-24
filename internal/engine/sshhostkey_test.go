package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestStartKeepsTheSSHHostKey checks that start makes the host key of the SSH servers in its directory, and
// that the next start keeps it.
func TestStartKeepsTheSSHHostKey(test *testing.T) {
	dir := test.TempDir()
	path := filepath.Join(dir, "ssh_host_ed25519_key")
	var keys [][]byte
	for range 2 {
		a := New(dir)
		a.Start()
		a.Stop()
		a.Wait()
		key, err := os.ReadFile(path)
		if err != nil {
			test.Fatal(err)
		}
		keys = append(keys, key)
	}
	if !bytes.Equal(keys[0], keys[1]) {
		test.Fatal("the second start replaced the SSH host key")
	}
}
