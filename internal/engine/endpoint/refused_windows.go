package endpoint

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isRefused tells whether err, of a dial, is that nothing listens there.
func isRefused(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }
