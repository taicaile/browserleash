//go:build !darwin

package main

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
}
