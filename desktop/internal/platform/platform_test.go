package platform

import (
	"runtime"
	"strings"
	"testing"
)

func TestCurrentCapability_HonestManualOnlyAcrossPlatforms(t *testing.T) {
	cap := CurrentCapability()
	if cap.OS != runtime.GOOS {
		t.Fatalf("expected OS %q, got %q", runtime.GOOS, cap.OS)
	}
	if cap.AutoAllowSupported {
		t.Fatalf("expected AutoAllowSupported=false on %s until native AX automation is wired", runtime.GOOS)
	}
	if !strings.Contains(cap.PlatformNote, "future release") {
		t.Fatalf("expected honest PlatformNote, got %q", cap.PlatformNote)
	}
	if DefaultProvider().IsAccessibilityTrusted() {
		t.Fatal("expected IsAccessibilityTrusted=false with zero host TCC/AX queries")
	}
}
