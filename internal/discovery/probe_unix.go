//go:build !windows

package discovery

import (
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func detectRunningChromiumBrowsers(ctx context.Context, filter Browser) (bool, string, map[Browser]bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(probeCtx, "ps", "-axo", "comm=").Output()
	if err != nil {
		return false, "", nil
	}
	lines := strings.Split(string(out), "\n")
	return selectRunningBrowsers(lines, runtime.GOOS, filter)
}

// readBoundedActivePortFile verifies path is a regular file (blocking FIFOs, devices, sockets),
// opens it with O_NONBLOCK to close any TOCTOU swap window, re-checks fstat on the open descriptor,
// and caps bytes read at maxActivePortBytes (4 KiB).
func readBoundedActivePortFile(path string) ([]byte, error) {
	return readBoundedFile(path, maxActivePortBytes)
}

func readBoundedLocalStateFile(path string) ([]byte, error) {
	return readBoundedFile(path, maxLocalStateBytes)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if err := checkRegularTarget(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		return nil, errActivePortNotRegular
	}
	if finfo.Size() > maxBytes {
		return nil, errActivePortTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errActivePortTooLarge
	}
	return data, nil
}
