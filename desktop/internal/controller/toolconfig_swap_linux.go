//go:build linux

package controller

import "golang.org/x/sys/unix"

// renameSwapAt atomically exchanges two directory entries inside the same pinned directory fd
// using Linux renameat2(RENAME_EXCHANGE).
func renameSwapAt(dirFD int, nameA, nameB string) error {
	return unix.Renameat2(dirFD, nameA, dirFD, nameB, unix.RENAME_EXCHANGE)
}
