package proxies

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/wzshiming/bored/config"
	"golang.org/x/crypto/ssh"
)

// TestLoadSSHHostKeyPersists checks that the first load makes an ed25519 key and writes it, creating the directory,
// with mode 0600 where modes apply, and that the next load returns that key.
func TestLoadSSHHostKeyPersists(t *testing.T) {
	path := sshHostKeyPath(filepath.Join(t.TempDir(), "config"))
	first, err := loadSSHHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(first)
	if err != nil {
		t.Fatal(err)
	}
	if got := signer.PublicKey().Type(); got != ssh.KeyAlgoED25519 {
		t.Fatalf("key type = %q, want %q", got, ssh.KeyAlgoED25519)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	second, err := loadSSHHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the second load returned another key")
	}
	if matches, _ := filepath.Glob(path + ".*.tmp"); len(matches) != 0 {
		t.Fatalf("temporary files left: %v", matches)
	}
}

// TestLoadSSHHostKeyCorrupt checks that a file that is no key is reported and replaced by a new key, which the next
// load returns without error.
func TestLoadSSHHostKeyCorrupt(t *testing.T) {
	path := sshHostKeyPath(t.TempDir())
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadSSHHostKey(path)
	if err == nil {
		t.Fatal("loadSSHHostKey() of a corrupt file returned no error")
	}
	if _, perr := ssh.ParsePrivateKey(key); perr != nil {
		t.Fatalf("returned key: %v", perr)
	}
	again, err := loadSSHHostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, again) {
		t.Fatal("the replaced key was not written")
	}
}

// TestLoadSSHHostKeyUnwritable checks that a key that cannot be written is still returned, with the error.
func TestLoadSSHHostKeyUnwritable(t *testing.T) {
	// A directory where the file should be: it can be neither read as a key nor replaced.
	path := sshHostKeyPath(t.TempDir())
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := loadSSHHostKey(path)
	if err == nil {
		t.Fatal("loadSSHHostKey() returned no error")
	}
	if _, perr := ssh.ParsePrivateKey(key); perr != nil {
		t.Fatalf("returned key: %v", perr)
	}
}

// TestUseSSHHostKeyKeepsTheKey checks that the first use makes the host key of the SSH servers in the directory, that the
// next, as at the next start, keeps it, and that the servers present it.
func TestUseSSHHostKeyKeepsTheKey(t *testing.T) {
	resetSSHHostKey(t)
	dir := t.TempDir()
	var keys [][]byte
	for range 2 {
		UseSSHHostKey(dir)
		key, err := os.ReadFile(sshHostKeyPath(dir))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if !bytes.Equal(keys[0], keys[1]) {
		t.Fatal("the second start replaced the SSH host key")
	}
	signer, err := ssh.ParsePrivateKey(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	address, _ := startProxy(t, []config.Protocol{{Type: config.ProtocolSSH}})
	presented, err := sshHostKeyOf(t, address)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(presented.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatal("the SSH server presents another key than the one kept")
	}
}
