package version

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionHelpersAndDefaults(t *testing.T) {
	origVer, origCommit, origDate := Version, Commit, BuildDate
	t.Cleanup(func() {
		Version, Commit, BuildDate = origVer, origCommit, origDate
	})

	// Verify Version matches root VERSION file.
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("read root VERSION: %v", err)
	}
	rootVersion := strings.TrimSpace(string(rootBytes))
	if Canonical() != rootVersion {
		t.Fatalf("internal/version.Version (%q) does not match root VERSION (%q)", Canonical(), rootVersion)
	}

	Version = "v1.2.3-rc.1"
	Commit = "abc1234"
	BuildDate = "2026-05-01T12:00:00Z"

	if got := Canonical(); got != "1.2.3-rc.1" {
		t.Fatalf("Canonical() = %q, want 1.2.3-rc.1", got)
	}
	if got := Short(); got != "v1.2.3-rc.1" {
		t.Fatalf("Short() = %q, want v1.2.3-rc.1", got)
	}
	wantFull := "v1.2.3-rc.1 (commit abc1234, built 2026-05-01T12:00:00Z)"
	if got := Full(); got != wantFull {
		t.Fatalf("Full() = %q, want %q", got, wantFull)
	}

	info := Current()
	if info.Version != "1.2.3-rc.1" || info.Commit != "abc1234" || info.BuildDate != "2026-05-01T12:00:00Z" {
		t.Fatalf("unexpected Current(): %+v", info)
	}

	// Empty values fall back safely.
	Version, Commit, BuildDate = "", "  ", ""
	if got := Canonical(); got != "0.0.0-dev" {
		t.Fatalf("empty Canonical() = %q, want 0.0.0-dev", got)
	}
	if got := Full(); got != "v0.0.0-dev (commit dev, built unknown)" {
		t.Fatalf("empty Full() = %q", got)
	}
}
