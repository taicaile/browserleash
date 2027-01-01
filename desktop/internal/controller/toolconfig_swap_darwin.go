//go:build darwin

package controller

import "golang.org/x/sys/unix"

// renameSwapAt atomically exchanges two directory entries inside the same pinned directory fd
// using macOS renameatx_np(RENAME_SWAP).
func renameSwapAt(dirFD int, nameA, nameB string) error {
	return unix.RenameatxNp(dirFD, nameA, dirFD, nameB, unix.RENAME_SWAP)
}
