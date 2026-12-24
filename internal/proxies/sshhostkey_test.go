package proxies

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/wzshiming/bored/config"
	"golang.org/x/crypto/ssh"
)

// resetSSHHostKey makes the test start without a key set by setSSHHostKey and puts back the one before it after.
func resetSSHHostKey(t *testing.T) {
	t.Helper()
	old := sshHostKeyQuery.Swap(nil)
	t.Cleanup(func() { sshHostKeyQuery.Store(old) })
}

// sshHostKeyOf connects an SSH client to address, offering only algorithms, all when empty, and returns the host
// key the server presented, nil when the handshake failed before.
func sshHostKeyOf(t *testing.T, address string, algorithms ...string) (ssh.PublicKey, error) {
	t.Helper()
	var got ssh.PublicKey
	client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
		User: "u",
		Auth: []ssh.AuthMethod{ssh.Password("p")},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return nil
		},
		HostKeyAlgorithms: algorithms,
		Timeout:           5 * time.Second,
	})
	if err == nil {
		client.Close()
	}
	return got, err
}

// TestSSHListenerUsesSetHostKey checks that the SSH server of a listener presents the key setSSHHostKey set, as
// UseSSHHostKey sets that of the config directory.
func TestSSHListenerUsesSetHostKey(t *testing.T) {
	resetSSHHostKey(t)
	key, err := loadSSHHostKey(sshHostKeyPath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := setSSHHostKey(key); err != nil {
		t.Fatal(err)
	}
	address, _ := startProxy(t, []config.Protocol{{Type: "socks5"}, {Type: "ssh"}})
	got, err := sshHostKeyOf(t, address)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatalf("host key = %s, want %s", ssh.FingerprintSHA256(got), ssh.FingerprintSHA256(signer.PublicKey()))
	}
}

// TestSSHListenerProcessHostKey checks that without setSSHHostKey every SSH listener presents one ed25519 key, made
// once for the process, and no RSA key, which sshproxy would otherwise make for each.
func TestSSHListenerProcessHostKey(t *testing.T) {
	resetSSHHostKey(t)
	first, _ := startProxy(t, []config.Protocol{{Type: "ssh"}})
	second, _ := startProxy(t, []config.Protocol{{Type: "ssh"}})
	firstKey, err := sshHostKeyOf(t, first)
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := sshHostKeyOf(t, second)
	if err != nil {
		t.Fatal(err)
	}
	if firstKey.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("host key type = %q, want %q", firstKey.Type(), ssh.KeyAlgoED25519)
	}
	if !bytes.Equal(firstKey.Marshal(), secondKey.Marshal()) {
		t.Fatal("two listeners presented different host keys")
	}
	if _, err := sshHostKeyOf(t, first, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA); err == nil {
		t.Fatal("the server has an RSA host key")
	}
}

// TestSetSSHHostKeyInvalid checks that setSSHHostKey refuses what is not a private key and keeps the key before.
func TestSetSSHHostKeyInvalid(t *testing.T) {
	resetSSHHostKey(t)
	if err := setSSHHostKey([]byte("not a key")); err == nil {
		t.Fatal("setSSHHostKey() accepted an invalid key")
	}
	if sshHostKeyQuery.Load() != nil {
		t.Fatal("an invalid key was set")
	}
}
