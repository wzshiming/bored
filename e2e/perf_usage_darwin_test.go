//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ttPerfReadUsage is the processor time, in seconds, and the resident memory, in bytes, of the process pid, see ps(1).
func ttPerfReadUsage(pid int) (seconds float64, resident uint64, err error) {
	cmd := exec.Command("ps", "-o", "rss=,time=", "-p", strconv.Itoa(pid))
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, fmt.Errorf("ps of %d: %w", pid, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return 0, 0, fmt.Errorf("ps of %d: %q", pid, out)
	}
	kilobytes, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	// The time is minutes:seconds, with hundredths, hours before them if any.
	for part := range strings.SplitSeq(fields[1], ":") {
		n, err := strconv.ParseFloat(part, 64)
		if err != nil {
			return 0, 0, err
		}
		seconds = seconds*60 + n
	}
	return seconds, kilobytes << 10, nil
}
