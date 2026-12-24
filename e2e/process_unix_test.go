//go:build e2e && (darwin || linux)

package e2e

import (
	"os"
	"os/exec"
	"syscall"
)

// ttInterruptible has cmd start a process that ttInterrupt can end.
func ttInterruptible(*exec.Cmd) {}

// ttTie does nothing: a program of the process group of the test takes the Ctrl-C of its terminal as well.
func ttTie(*os.Process) error { return nil }

// ttInterrupt asks process to end.
func ttInterrupt(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}
