//go:build darwin && cgo

package main

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/taicaile/browserleash/desktop/internal/controller"
)

func TestWorkspaceIconRetinaPNG(t *testing.T) {
	// Use a system app available on CI. No app artwork is stored in fixtures.
	load := newToolIconLoader()
	data, err := base64.StdEncoding.DecodeString(load("finder", "/System/Library/CoreServices/Finder.app"))
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 48 || b.Dy() != 48 {
		t.Fatalf("expected 24pt @2x, got %v", b)
	}
	if _, _, _, a := img.At(24, 24).RGBA(); a == 0 {
		t.Fatal("empty icon center")
	}
	if load("missing", filepath.Join(t.TempDir(), "Missing.app")) != "" || load("invalid", t.TempDir()) != "" {
		t.Fatal("unavailable bundle should keep the badge")
	}
}

func TestToolStatusesCacheIconsAndFallBack(t *testing.T) {
	home := t.TempDir()
	bundle := filepath.Join(home, "Applications", "Orca.app")
	if err := os.MkdirAll(bundle, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, ".orca"), 0700); err != nil {
		t.Fatal(err)
	}
	calls := 0
	ctrl := controller.New(controller.Options{
		HomeDir: home, StateDir: t.TempDir(),
		LookPathFn: func(bin string) (string, error) { return "/bin/" + bin, nil },
		ToolIconFn: cachedToolIcons(func(path string) string {
			calls++
			if filepath.Base(path) != "Orca.app" {
				t.Fatalf("unexpected icon request for %q", path)
			}
			return "test-icon"
		}),
	})
	check := func(want string, wantCalls int) {
		t.Helper()
		for _, st := range ctrl.GetToolStatuses().Tools {
			if st.Tool == "orca" {
				if st.IconPNG != want || st.InstallSource != "config_dir" {
					t.Fatalf("unexpected status %+v", st)
				}
			} else if st.IconPNG != "" {
				t.Fatalf("unexpected icon for %s", st.Tool)
			}
		}
		if calls != wantCalls {
			t.Fatalf("loaded %d times, want %d", calls, wantCalls)
		}
	}
	check("test-icon", 1)
	check("test-icon", 1)
	updated := time.Now().Add(time.Hour)
	if err := os.Chtimes(bundle, updated, updated); err != nil {
		t.Fatal(err)
	}
	check("test-icon", 2)
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	check("", 2)
}
