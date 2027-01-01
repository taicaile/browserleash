package controller

import (
	"github.com/taicaile/browserleash/internal/policy"
	"github.com/taicaile/browserleash/internal/server"
)

const (
	QuitBehaviorRestoreOnQuit = server.QuitBehaviorRestoreOnQuit
	QuitBehaviorKeepProtected = server.QuitBehaviorKeepProtected
	// DefaultDesktopProtectionMode is the fresh first-run protection mode when no
	// explicit persisted preference or policy mode exists yet on disk.
	DefaultDesktopProtectionMode = server.DefaultProtectionMode
)

// ErrPrefsSymlink is returned when desktop_prefs.json is a symlink or non-regular file.
var ErrPrefsSymlink = server.ErrPrefsSymlink

// DesktopPrefs stores strictly non-sensitive desktop UI preferences such as the user's
// last explicitly selected protection mode. Temporary Full Access is NEVER persisted.
type DesktopPrefs = server.DesktopPrefs

// DesktopPrefsPath returns the full path to the desktop preferences file inside stateDir.
func DesktopPrefsPath(stateDir string) string {
	return server.DesktopPrefsPath(stateDir)
}

// LoadDesktopProtectionMode safely loads the saved desktop protection mode from stateDir.
// Returns (mode, true, nil) when a valid saved preference ("look_only", "ask_risky", or
// "safe_assist") is present. If the file does not exist, returns (DefaultDesktopProtectionMode, false, nil).
// On symlink, corrupt JSON, oversized file, or unknown/unsafe mode, fails closed to ModeLookOnly.
func LoadDesktopProtectionMode(stateDir string) (policy.Mode, bool, error) {
	return server.LoadProtectionMode(stateDir)
}

// LoadDesktopProtectionModeWithLegacyFallback safely loads the saved desktop protection mode
// from stateDir, falling back to legacyStateDir (e.g. ~/.cdpproxy) ONLY when the primary
// desktop_prefs.json does not exist yet and primary stateDir has not been marked migrated.
// Any corrupt, oversized, or symlinked preference file strictly fails closed to ModeLookOnly.
func LoadDesktopProtectionModeWithLegacyFallback(stateDir, legacyStateDir string) (policy.Mode, bool, error) {
	return server.LoadProtectionModeWithLegacyFallback(stateDir, legacyStateDir)
}

// LegacyStateDirFor returns the legacy ~/.cdpproxy path ONLY when stateDir is the
// canonical ~/.browserleash directory for homeDir, keeping custom --state-dir and
// isolated test directories strictly independent.
func LegacyStateDirFor(stateDir, homeDir string) string {
	return server.LegacyStateDirFor(stateDir, homeDir)
}

// MigrateLegacyPolicyIfNeeded performs a safe, atomic, non-clobbering one-time copy of a
// validated regular <legacyStateDir>/policy.yaml into <stateDir>/policy.yaml ONLY when
// primary stateDir has not been marked migrated and primary policy.yaml does not exist yet.
func MigrateLegacyPolicyIfNeeded(stateDir, legacyStateDir string) (bool, error) {
	return server.MigrateLegacyPolicyIfNeeded(stateDir, legacyStateDir)
}

// MigrateLegacyStateIfNeeded coordinates one-time, atomic, non-clobbering migration of
// policy.yaml and desktop_prefs.json from legacyStateDir into stateDir and writes the
// one-time migration marker so deleted primary files never resurrect legacy settings.
func MigrateLegacyStateIfNeeded(stateDir, legacyStateDir string) {
	server.MigrateLegacyStateIfNeeded(stateDir, legacyStateDir)
}

// SaveDesktopProtectionModeIfAbsent atomically creates <stateDir>/desktop_prefs.json ONLY
// when absent, never clobbering a concurrently saved primary preference file.
func SaveDesktopProtectionModeIfAbsent(stateDir string, mode policy.Mode) (bool, error) {
	return server.SaveProtectionModeIfAbsent(stateDir, mode)
}

// SaveDesktopProtectionMode atomically persists one of the three safe guard modes
// ("look_only", "ask_risky", "safe_assist") to <stateDir>/desktop_prefs.json with 0600
// permissions while rejecting symlinks. Temporary Full Access is strictly rejected.
func SaveDesktopProtectionMode(stateDir string, mode policy.Mode) error {
	return server.SaveProtectionMode(stateDir, mode)
}
