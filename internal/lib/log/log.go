// Package log is the log of the runtime: structured lines to stderr, or to the handler of the program that runs it.
package log

import (
	"context"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

var current atomic.Pointer[slog.Handler]

func init() { SetHandler(nil) }

// SetHandler has every later record go to handler, or as text to stderr for nil.
func SetHandler(handler slog.Handler) {
	if handler == nil {
		handler = slog.NewTextHandler(os.Stderr, nil)
	}
	current.Store(&handler)
}

// Error logs err.
func Error(err error, msg string, keysAndValues ...any) {
	write(slog.LevelError, msg, err, keysAndValues)
}

// Warn logs a warning.
func Warn(msg string, keysAndValues ...any) { write(slog.LevelWarn, msg, nil, keysAndValues) }

// Info logs information.
func Info(msg string, keysAndValues ...any) { write(slog.LevelInfo, msg, nil, keysAndValues) }

// write logs msg at level with err first, unless nil, then keysAndValues, as slog.Logger would, but for the caller, which
// that looks up for each record.
func write(level slog.Level, msg string, err error, keysAndValues []any) {
	ctx, handler := context.Background(), *current.Load()
	if !handler.Enabled(ctx, level) {
		return
	}
	r := slog.NewRecord(time.Now(), level, msg, 0)
	if err != nil {
		r.Add("err", err)
	}
	r.Add(keysAndValues...)
	_ = handler.Handle(ctx, r)
}
