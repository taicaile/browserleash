//go:build windows

package discovery

import (
	"context"
	"encoding/csv"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func detectRunningChromiumBrowsers(ctx context.Context, filter Browser) (bool, string, map[Browser]bool) {
	probeCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, "tasklist", "/NH", "/FO", "CSV")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return false, "", nil
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return false, "", nil
	}
	names := make([]string, 0, len(rows))
	for _, row := range rows {
		if len(row) > 0 && strings.TrimSpace(row[0]) != "" {
			names = append(names, row[0])
		}
	}
	return selectRunningBrowsers(names, "windows", filter)
}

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
	f, err := os.Open(path)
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
