package endpoint

import (
	"fmt"
	"net"
	"os"
	"time"
)

// listenUnix listens on the unix socket path, which only the user of this process, and root, may connect to. On Windows
// that is up to the directory it is in.
func listenUnix(path string) (net.Listener, error) {
	if err := removeStale(path); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// removeStale removes the socket at path that a process that was killed left there, which nothing can listen at while it
// exists. It fails for what is no socket, and for one that is listened at.
func removeStale(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("listen unix %s: a file that is no socket is there", path)
	}
	connection, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		connection.Close()
		return fmt.Errorf("listen unix %s: another process listens there", path)
	}
	if !isRefused(err) {
		return fmt.Errorf("listen unix %s: %w", path, err)
	}
	return os.Remove(path)
}
