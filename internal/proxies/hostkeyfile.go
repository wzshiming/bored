package proxies

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/wzshiming/bored/internal/lib/log"
	"github.com/wzshiming/bored/internal/proxies/atomicfile"
	"golang.org/x/crypto/ssh"
)

// UseSSHHostKey gives the SSH servers of the proxies started from now on the host key kept in configDir, made there at
// the first start, so that SSH clients see the same host from one start to the next. A key file that is broken is
// replaced, and one that cannot be written leaves the key of this run only; both are logged.
func UseSSHHostKey(configDir string) {
	path := sshHostKeyPath(configDir)
	key, err := loadSSHHostKey(path)
	if err != nil {
		log.Warn("Load the SSH host key, a new one is used", "path", path, "err", err)
	}
	if key == nil {
		return
	}
	if err := setSSHHostKey(key); err != nil {
		log.Warn("Set the SSH host key", "path", path, "err", err)
	}
}

// sshHostKeyPath is the file of the host key the SSH servers of the proxies present, under the config directory.
func sshHostKeyPath(configDir string) string {
	return filepath.Join(configDir, "ssh_host_ed25519_key")
}

// sshHostKeyMode is the mode of the host key file, a private key: only its owner may read it.
const sshHostKeyMode = 0o600

// loadSSHHostKey reads the PEM of the private key at path, or makes a new ed25519 key and writes it there with mode
// 0600 when there is none, so that the SSH servers of the proxies keep their host key from one start to the next. A
// file it cannot read or parse is replaced by a new key. The key it returns is usable even when err is not nil: err
// then tells, for the caller to log, what was wrong with the file or that the new key could not be written, in which
// case the key lasts as long as the process. Only a failure to make a key at all returns no key.
func loadSSHHostKey(path string) ([]byte, error) {
	data, err := atomicfile.Read(path)
	if err == nil {
		_, err = ssh.ParsePrivateKey(data)
		if err == nil {
			return data, nil
		}
		err = fmt.Errorf("parse %s: %w", path, err)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	data, genErr := newSSHHostKey()
	if genErr != nil {
		return nil, errors.Join(err, genErr)
	}
	return data, errors.Join(err, atomicfile.Write(path, data, sshHostKeyMode))
}

// newSSHHostKey makes a new ed25519 private key, as the PEM of its OpenSSH encoding.
func newSSHHostKey() ([]byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}
