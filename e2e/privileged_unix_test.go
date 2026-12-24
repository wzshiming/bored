//go:build e2e && (darwin || linux)

package e2e

import "os"

const ttE2ENotPrivileged = "needs root, as tun.Open fails with ErrNotElevated without it"

func ttE2EPrivileged() bool {
	return os.Geteuid() == 0
}
