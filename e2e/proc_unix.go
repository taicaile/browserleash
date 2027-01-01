//go:build e2e && unix

package e2e

import (
	"os/exec"
	"syscall"
	"time"
)

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func stopProcess(cmd *exec.Cmd, waitCh <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	select {
	case <-waitCh:
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		return
	default:
	}

	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
	} else {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}

	select {
	case <-waitCh:
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		return
	case <-time.After(3 * time.Second):
	}

	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
	} else {
		_ = cmd.Process.Kill()
	}
	select {
	case <-waitCh:
	case <-time.After(3 * time.Second):
	}
}
