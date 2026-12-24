package capture

import "golang.org/x/sys/windows"

// isElevated reports whether this process has administrator privileges.
func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }
