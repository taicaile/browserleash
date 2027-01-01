//go:build e2e && !unix

package e2e

import (
	"os/exec"
	"time"
)

func configureProcessGroup(cmd *exec.Cmd) {}

func stopProcess(cmd *exec.Cmd, waitCh <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	select {
	case <-waitCh:
		return
	default:
	}
	_ = cmd.Process.Kill()
	select {
	case <-waitCh:
	case <-time.After(3 * time.Second):
	}
}
