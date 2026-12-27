//go:build !windows

package reload

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// Notify returns a channel that receives when a reload of this process is asked for, until stop is called.
func Notify() (signals <-chan struct{}, stop func(), err error) {
	received, reloads, done := make(chan os.Signal, 1), make(chan struct{}, 1), make(chan struct{})
	signal.Notify(received, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-received:
				ask(reloads)
			case <-done:
				return
			}
		}
	}()
	return reloads, sync.OnceFunc(func() {
		signal.Stop(received)
		close(done)
	}), nil
}

// Send asks the process pid, a runtime that called Notify, for a reload.
func Send(pid int) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer process.Release()
	return process.Signal(syscall.SIGHUP)
}
