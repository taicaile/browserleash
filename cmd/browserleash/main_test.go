package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestGoInstallProducesBrowserLeashBinary verifies P2 #5:
// `go install ./cmd/browserleash` into an empty GOBIN produces an executable `browserleash` binary.
func TestGoInstallProducesBrowserLeashBinary(t *testing.T) {
	gobin := t.TempDir()
	cmd := exec.Command("go", "install", ".")
	cmd.Env = append(os.Environ(), "GOBIN="+gobin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go install ./cmd/browserleash failed: %v\n%s", err, string(out))
	}

	binName := "browserleash"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(gobin, binName)
	if fi, err := os.Stat(binPath); err != nil || fi.IsDir() {
		t.Fatalf("expected %s in GOBIN, err=%v", binPath, err)
	}

	verOut, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("%s version failed: %v\n%s", binPath, err, string(verOut))
	}
	if !strings.Contains(string(verOut), "browserleash v") {
		t.Fatalf("unexpected version output: %q", string(verOut))
	}
}
