//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
)

// ttPerfReadUsage is the processor time, in seconds, and the resident memory, in bytes, of the process pid, see proc(5).
func ttPerfReadUsage(pid int) (seconds float64, resident uint64, err error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, err
	}
	// The name in parentheses may hold spaces; the state, field 3, follows it.
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 22 {
		return 0, 0, fmt.Errorf("/proc/%d/stat: %q", pid, stat)
	}
	field := func(number int) uint64 {
		n, parseErr := strconv.ParseUint(string(fields[number-3]), 10, 64)
		if parseErr != nil && err == nil {
			err = parseErr
		}
		return n
	}
	// utime and stime are in ticks of USER_HZ, 100 a second on every architecture Go runs on; rss is in pages.
	seconds = float64(field(14)+field(15)) / 100
	resident = field(24) * uint64(os.Getpagesize())
	return seconds, resident, err
}
