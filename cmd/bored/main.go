// Command bored runs the headless runtime alone: the proxies, the forwards and the captures of a
// configuration file, until a signal. It has no user interface and no OS service, and asks nobody for
// privileges: run it as an administrator to capture.
//
// Another program configures it by the file: it writes the file, then asks for a reload, with SIGHUP or, on every
// system, `bored -reload PID`, see package reload. A file that is refused leaves the configuration before
// running. What it does shows in its metrics, once admin.metrics.listen in the file has it serve them, and in its REST
// API once admin.api.listen does, each at a port or a unix socket. What the file names by URL it downloads.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	_ "time/tzdata"

	"github.com/wzshiming/bored"
	"github.com/wzshiming/bored/reload"
)

func main() {
	dir := flag.String("d", ".", "`directory` of the files of the runtime, which the paths of the configuration with a leading dot are below")
	file := flag.String("f", "", "configuration `file`; config.yaml of the directory unless given")
	pid := flag.Int("reload", 0, "have the runtime that runs as process `PID` read its configuration again, and exit")
	flag.Parse()
	if *pid != 0 {
		exitOn(reload.Send(*pid))
		return
	}
	// First thing, as SIGHUP ends a process that does not ask for it.
	reloads, stopReloads, err := reload.Notify()
	exitOn(err)
	defer stopReloads()
	if os.Getenv("GOGC") == "" {
		// To keep the memory a burst of traffic takes down.
		debug.SetGCPercent(50)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	exitOn(run(ctx, *dir, *file, reloads))
}

// exitOn ends the program with err unless it is nil.
func exitOn(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run runs the configuration in file until ctx ends, and reads it again on each of reloads. Only the first one that is
// refused ends it.
func run(ctx context.Context, dir, file string, reloads <-chan struct{}) error {
	handler := slog.NewTextHandler(os.Stderr, nil)
	runtime, err := bored.Start(bored.Options{Dir: dir, Config: file, Log: handler})
	if err != nil {
		return err
	}
	defer runtime.Stop()
	logger := slog.New(handler)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-reloads:
			if err := runtime.Reload(); err != nil {
				logger.Error("Reload the configuration", "err", err)
			} else {
				logger.Info("Reloaded the configuration", "file", file)
			}
		}
	}
}
