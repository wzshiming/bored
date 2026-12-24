//go:build !windows

package capture

import "os"

// isElevated reports whether this process has administrator privileges.
func isElevated() bool { return os.Geteuid() == 0 }
