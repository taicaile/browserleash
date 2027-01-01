//go:build !windows

package policy

import (
	"errors"
	"os"
	"syscall"
)

// tryLockPolicyFile attempts a non-blocking exclusive advisory lock on f.
// Returns (true, nil) on acquisition, (false, nil) if currently held by another holder.
func tryLockPolicyFile(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return false, nil
		}
		return false, err
	}
}

func unlockPolicyFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
