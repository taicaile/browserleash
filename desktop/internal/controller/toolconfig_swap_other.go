//go:build !windows && !darwin && !linux

package controller

import "golang.org/x/sys/unix"

func renameSwapAt(dirFD int, nameA, nameB string) error {
	return unix.ENOTSUP
}
