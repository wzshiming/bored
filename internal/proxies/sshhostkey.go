package proxies

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// sshHostKeyQuery is the hostkey_data query, as sshproxy reads it, of the host key setSSHHostKey set; nil until then.
var sshHostKeyQuery atomic.Pointer[string]

// setSSHHostKey makes key, the PEM of a private key as loadSSHHostKey returns it, the host key of the SSH
// servers of the listeners started from now on, in place of the key made for the process; see sshHostKey.
func setSSHHostKey(key []byte) error {
	if _, err := ssh.ParsePrivateKey(key); err != nil {
		return err
	}
	query := hostKeyQuery(key)
	sshHostKeyQuery.Store(&query)
	return nil
}

// processSSHHostKeyQuery is the hostkey_data query of an ed25519 key made once per process, the host key of the SSH
// servers while setSSHHostKey has not been called, as for virtual listeners and tests that have no config directory.
var processSSHHostKeyQuery = sync.OnceValues(func() (string, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return "", err
	}
	return hostKeyQuery(pem.EncodeToMemory(block)), nil
})

// sshHostKey is the hostkey_data query of the host key of a new SSH server: the one setSSHHostKey set, else the
// one of the process.
func sshHostKey() (string, error) {
	if query := sshHostKeyQuery.Load(); query != nil {
		return *query, nil
	}
	return processSSHHostKeyQuery()
}

// hostKeyQuery is the hostkey_data query of key, in the base64 sshproxy decodes.
func hostKeyQuery(key []byte) string {
	return "hostkey_data=" + base64.RawURLEncoding.EncodeToString(key)
}
