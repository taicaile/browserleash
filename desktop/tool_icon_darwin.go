//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#include <stdlib.h>
extern char *browserleash_tool_icon(const char *path);
*/
import "C"

import (
	"os"
	"sync"
	"unsafe"
)

func newToolIconLoader() func(string, string) string {
	return cachedToolIcons(workspaceIconPNG)
}

// Keep at most one icon per catalog entry in memory. Recheck the bundle on
// each scan so removal, relocation and in-place updates don't leave stale art.
func cachedToolIcons(load func(string) string) func(string, string) string {
	type entry struct {
		path string
		info os.FileInfo
		png  string
	}
	var mu sync.Mutex
	icons := make(map[string]entry)
	return func(id, path string) string {
		mu.Lock()
		defer mu.Unlock()
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			return ""
		}
		old := icons[id]
		if old.path == path && os.SameFile(info, old.info) && info.ModTime().Equal(old.info.ModTime()) {
			return old.png
		}
		png := load(path)
		if png != "" {
			icons[id] = entry{path, info, png}
		}
		return png
	}
}

func workspaceIconPNG(path string) string {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	png := C.browserleash_tool_icon(p)
	if png == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(png))
	return C.GoString(png)
}
