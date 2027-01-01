//go:build !windows

package server

import (
	"errors"
	"syscall"
)

// IsProcessAlive reports whether a process with the given PID appears to exist on this host.
func IsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
