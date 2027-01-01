package main

import (
	"embed"
	"log"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

//go:embed build/appicon.png
var appIcon []byte

const (
	defaultWindowWidth         = 460
	defaultWindowHeight        = 596
	minWindowWidth             = 440
	minWindowHeight            = 540
	maxWindowWidth             = 560
	windowsNativeFrameHeightPx = 32
)

func buildMacAppMenu(app *App) *menu.Menu {
	appMenu := menu.NewMenu()
	appMenu.Append(menu.AppMenu())

	fileMenu := appMenu.AddSubmenu("File")
	fileMenu.AddText("Restore All Tools & Quit", nil, func(_ *menu.CallbackData) {
		if app == nil || app.shuttingDown.Load() {
			return
		}
		go app.restoreAllToolsAndQuitFromMenu()
	})
	fileMenu.AddText("Quit BrowserLeash", nil, func(_ *menu.CallbackData) {
		if app == nil || app.shuttingDown.Load() {
			return
		}
		go app.normalQuit()
	})

	appMenu.Append(menu.EditMenu())
	appMenu.Append(menu.WindowMenu())
	return appMenu
}

func newAppOptions(app *App) *options.App {
	winHeight := defaultWindowHeight
	minHeight := minWindowHeight
	var appMenu *menu.Menu
	if runtime.GOOS == "windows" {
		// Account for native Win32 titlebar chrome so the inner WebView2 viewport
		// keeps full ~596px height with zero vertical clipping and strictly one title bar.
		winHeight += windowsNativeFrameHeightPx
		minHeight += windowsNativeFrameHeightPx
	} else if runtime.GOOS == "darwin" {
		appMenu = buildMacAppMenu(app)
	}
	return &options.App{
		Title:             "BrowserLeash",
		Width:             defaultWindowWidth,
		Height:            winHeight,
		MinWidth:          minWindowWidth,
		MinHeight:         minHeight,
		MaxWidth:          maxWindowWidth,
		DisableResize:     false,
		HideWindowOnClose: runtime.GOOS == "darwin",
		Menu:              appMenu,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 246, G: 248, B: 250, A: 255},
		OnStartup:        app.startup,
		OnDomReady:       app.domReady,
		OnShutdown:       app.shutdown,
		OnBeforeClose:    app.beforeClose,
		Bind: []any{
			app,
		},
		Mac: &mac.Options{
			TitleBar:             mac.TitleBarHiddenInset(),
			Appearance:           mac.NSAppearanceNameAqua,
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			About: &mac.AboutInfo{
				Title:   "BrowserLeash",
				Message: "Permission Firewall for AI in Chrome.\nhttps://github.com/taicaile/browserleash",
				Icon:    appIcon,
			},
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Light,
		},
		Linux: &linux.Options{
			Icon:             appIcon,
			ProgramName:      "BrowserLeash",
			WebviewGpuPolicy: linux.WebviewGpuPolicyOnDemand,
		},
	}
}

func main() {
	app := NewApp()

	if err := wails.Run(newAppOptions(app)); err != nil {
		log.Fatalf("BrowserLeash desktop error: %v", err)
	}
}
