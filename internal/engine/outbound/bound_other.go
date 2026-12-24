//go:build !linux

package outbound

import "syscall"

// isBound tells whether the socket of raw is bound to an interface that it cannot be bound to again: none, here.
func isBound(syscall.RawConn) bool { return false }
