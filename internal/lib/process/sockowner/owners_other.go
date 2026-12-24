//go:build !darwin && !linux && !windows

package sockowner

import "context"

// owners is unsupported on this platform.
func owners(context.Context) (map[Socket]Process, error) {
	return nil, ErrUnsupported
}

// executable is unsupported on this platform.
func executable(context.Context, int) (string, error) {
	return "", ErrUnsupported
}
