//go:build e2e && windows

package e2e

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ttInterruptible has cmd start a process that ttInterrupt can end: in a process group of its own, as the event goes to a
// whole group, the test's own otherwise.
func ttInterruptible(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// ttJob is a job whose processes end with that of the test, however it ends: the system closes the only handle to it
// then. It is never closed before.
var ttJob = sync.OnceValues(func() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
})

// ttTie has process end with that of the test, which runs no cleanup when it is killed or takes a Ctrl-C, that a process
// group of its own keeps from process: its captures would go on taking the traffic of the machine.
func ttTie(process *os.Process) error {
	job, err := ttJob()
	if err != nil {
		return err
	}
	var assigned error
	if err := process.WithHandle(func(handle uintptr) { assigned = windows.AssignProcessToJobObject(job, windows.Handle(handle)) }); err != nil {
		return err
	}
	return assigned
}

// ttInterrupt asks process to end, by a CTRL_BREAK, which Go hands to a program as os.Interrupt: a new process group
// takes no CTRL_C.
func ttInterrupt(process *os.Process) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(process.Pid))
}
