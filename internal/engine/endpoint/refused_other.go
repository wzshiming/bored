//go:build !windows

package endpoint

import (
	"errors"
	"syscall"
)

// isRefused tells whether err, of a dial, is that nothing listens there.
func isRefused(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) }
