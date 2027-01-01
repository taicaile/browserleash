//go:build darwin

package main

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa

extern void cdpproxy_bring_to_front(void);
*/
import "C"

import (
	"context"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func bringWindowToFrontPlatform(ctx context.Context) {
	if hasWailsFrontend(ctx) {
		wailsruntime.Show(ctx)
		wailsruntime.WindowUnminimise(ctx)
		wailsruntime.WindowShow(ctx)
	}
	C.cdpproxy_bring_to_front()
}
