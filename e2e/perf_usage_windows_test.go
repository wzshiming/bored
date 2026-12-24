//go:build e2e

package e2e

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ttGetProcessMemoryInfo = windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")

// ttProcessMemoryCounters is PROCESS_MEMORY_COUNTERS.
type ttProcessMemoryCounters struct {
	size, pageFaultCount                               uint32
	peakWorkingSetSize, workingSetSize                 uintptr
	quotaPeakPagedPoolUsage, quotaPagedPoolUsage       uintptr
	quotaPeakNonPagedPoolUsage, quotaNonPagedPoolUsage uintptr
	pagefileUsage, peakPagefileUsage                   uintptr
}

// ttPerfReadUsage is the processor time, in seconds, and the resident memory, in bytes, of the process pid.
func ttPerfReadUsage(pid int) (seconds float64, resident uint64, err error) {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return 0, 0, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(process)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(process, &created, &exited, &kernel, &user); err != nil {
		return 0, 0, fmt.Errorf("processor time of %d: %w", pid, err)
	}
	// Both are durations in units of 100ns.
	units := func(t windows.Filetime) uint64 { return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime) }
	counters := ttProcessMemoryCounters{}
	counters.size = uint32(unsafe.Sizeof(counters))
	if ok, _, err := ttGetProcessMemoryInfo.Call(uintptr(process), uintptr(unsafe.Pointer(&counters)), uintptr(counters.size)); ok == 0 {
		return 0, 0, fmt.Errorf("memory of %d: %w", pid, err)
	}
	return float64(units(kernel)+units(user)) / 1e7, uint64(counters.workingSetSize), nil
}
