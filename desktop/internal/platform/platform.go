package platform

import "runtime"

// HonestPlatformNote is displayed on all platforms until native OS consent automation is wired.
const HonestPlatformNote = "BrowserLeash keeps one approved browser connection alive across all your AI tools. Optional timed auto-approval is planned for a future release."

// Capability describes platform-specific Layer B capabilities exposed to the desktop UI.
type Capability struct {
	OS                 string `json:"os"`
	AutoAllowSupported bool   `json:"auto_allow_supported"`
	PlatformNote       string `json:"platform_note,omitempty"`
}

// Provider abstracts OS capability queries.
type Provider interface {
	Capability() Capability
	IsAccessibilityTrusted() bool
}

type nativeProvider struct{}

// DefaultProvider returns the host OS platform provider.
func DefaultProvider() Provider {
	return nativeProvider{}
}

func (nativeProvider) Capability() Capability {
	return CurrentCapability()
}

func (nativeProvider) IsAccessibilityTrusted() bool {
	return false
}

// CurrentCapability reports honest Layer B capability metadata across all platforms.
// Timed auto-approval is intentionally disabled (Manual Only) until native consent clicking is implemented.
func CurrentCapability() Capability {
	return Capability{
		OS:                 runtime.GOOS,
		AutoAllowSupported: false,
		PlatformNote:       HonestPlatformNote,
	}
}
