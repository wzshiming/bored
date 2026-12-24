//go:build !windows

package main

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// notifyReloads returns a channel that receives when a reload of this process is asked for, until stop is called.
func notifyReloads() (signals <-chan struct{}, stop func(), err error) {
	received, reloads, done := make(chan os.Signal, 1), make(chan struct{}, 1), make(chan struct{})
	signal.Notify(received, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-received:
				askReload(reloads)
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

// sendReload asks the process pid, a runtime, for a reload.
func sendReload(pid int) error {
	process, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer process.Release()
	return process.Signal(syscall.SIGHUP)
}
