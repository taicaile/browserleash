package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/taicaile/browserleash/internal/policy"
)

const (
	// DesktopPrefsFileName is the filename inside stateDir storing the persisted guard mode.
	DesktopPrefsFileName = "desktop_prefs.json"
	// LegacyMigrationMarkerFileName is the legacy combined marker name retained for
	// backwards-compatible reads if already present on disk.
	LegacyMigrationMarkerFileName = ".legacy_migrated"
	// LegacyPolicyMigrationMarkerFileName records that legacy ~/.cdpproxy/policy.yaml
	// migration is complete (or primary policy state was initialized/deleted), tracked
	// independently from desktop_prefs.json so malformed legacy prefs never causes
	// deleted primary policies to resurrect.
	LegacyPolicyMigrationMarkerFileName = ".legacy_policy_migrated"
	// LegacyPrefsMigrationMarkerFileName records that legacy ~/.cdpproxy/desktop_prefs.json
	// migration is complete (or primary prefs were explicitly saved).
	LegacyPrefsMigrationMarkerFileName = ".legacy_prefs_migrated"
	maxDesktopPrefsBytes               = 64 * 1024
	// DefaultProtectionMode is the fresh first-run protection mode when no explicit persisted
	// preference or policy mode exists yet on disk.
	DefaultProtectionMode     = policy.ModeSafeAssist
	QuitBehaviorRestoreOnQuit = "restore_on_quit"
	QuitBehaviorKeepProtected = "keep_protected"
)

// ErrPrefsSymlink is returned when desktop_prefs.json is a symlink or non-regular file.
var ErrPrefsSymlink = errors.New("desktop preferences file must be a regular file (symlinks are rejected)")

// DesktopPrefs stores strictly non-sensitive UI/CLI preferences such as the user's
// last explicitly selected protection mode. Temporary Full Access is NEVER persisted.
type DesktopPrefs struct {
	QuitBehavior   string `json:"quit_behavior,omitempty"`
	ProtectionMode string `json:"protection_mode,omitempty"`
}

// DesktopPrefsPath returns the full path to the protection-mode preferences file inside stateDir.
func DesktopPrefsPath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, DesktopPrefsFileName)
}

// LegacyMigrationMarkerPath returns the full path to the legacy combined migration marker.
func LegacyMigrationMarkerPath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, LegacyMigrationMarkerFileName)
}

// LegacyPolicyMigrationMarkerPath returns the full path to the per-file policy migration marker.
func LegacyPolicyMigrationMarkerPath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, LegacyPolicyMigrationMarkerFileName)
}

// LegacyPrefsMigrationMarkerPath returns the full path to the per-file prefs migration marker.
func LegacyPrefsMigrationMarkerPath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, LegacyPrefsMigrationMarkerFileName)
}

func isRegularMarkerFile(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// HasLegacyMigrationMarker reports whether primary stateDir has the combined migration marker.
func HasLegacyMigrationMarker(stateDir string) bool {
	return isRegularMarkerFile(LegacyMigrationMarkerPath(stateDir))
}

// HasLegacyPolicyMigrated reports whether policy.yaml migration from ~/.cdpproxy is complete.
func HasLegacyPolicyMigrated(stateDir string) bool {
	return isRegularMarkerFile(LegacyPolicyMigrationMarkerPath(stateDir)) || HasLegacyMigrationMarker(stateDir)
}

// HasLegacyPrefsMigrated reports whether desktop_prefs.json migration from ~/.cdpproxy is complete.
func HasLegacyPrefsMigrated(stateDir string) bool {
	return isRegularMarkerFile(LegacyPrefsMigrationMarkerPath(stateDir)) || HasLegacyMigrationMarker(stateDir)
}

// MarkLegacyPolicyMigrated atomically creates <stateDir>/.legacy_policy_migrated without clobbering.
func MarkLegacyPolicyMigrated(stateDir string) error {
	markerPath := LegacyPolicyMigrationMarkerPath(stateDir)
	if markerPath == "" {
		return nil
	}
	_, err := writeFileNoClobber(markerPath, []byte("v1\n"), 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// MarkLegacyPrefsMigrated atomically creates <stateDir>/.legacy_prefs_migrated without clobbering.
func MarkLegacyPrefsMigrated(stateDir string) error {
	markerPath := LegacyPrefsMigrationMarkerPath(stateDir)
	if markerPath == "" {
		return nil
	}
	_, err := writeFileNoClobber(markerPath, []byte("v1\n"), 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

// MarkLegacyMigrated atomically marks both policy.yaml and desktop_prefs.json legacy migrations complete.
func MarkLegacyMigrated(stateDir string) error {
	err1 := MarkLegacyPolicyMigrated(stateDir)
	err2 := MarkLegacyPrefsMigrated(stateDir)
	if err1 != nil {
		return err1
	}
	return err2
}

// CanFallbackToLegacyPolicy reports whether stateDir may fall back to legacyStateDir/policy.yaml.
func CanFallbackToLegacyPolicy(stateDir, legacyStateDir string) bool {
	primaryDir := strings.TrimSpace(stateDir)
	legacyDir := strings.TrimSpace(legacyStateDir)
	if primaryDir == "" || legacyDir == "" || sameCleanFilePath(primaryDir, legacyDir) {
		return false
	}
	return !HasLegacyPolicyMigrated(primaryDir)
}

// CanFallbackToLegacyPrefs reports whether stateDir may fall back to legacyStateDir/desktop_prefs.json.
func CanFallbackToLegacyPrefs(stateDir, legacyStateDir string) bool {
	primaryDir := strings.TrimSpace(stateDir)
	legacyDir := strings.TrimSpace(legacyStateDir)
	if primaryDir == "" || legacyDir == "" || sameCleanFilePath(primaryDir, legacyDir) {
		return false
	}
	return !HasLegacyPrefsMigrated(primaryDir)
}

// CanFallbackToLegacy reports whether stateDir is eligible to read legacyStateDir as a fallback
// for either policy or prefs. Prefer CanFallbackToLegacyPolicy or CanFallbackToLegacyPrefs.
func CanFallbackToLegacy(stateDir, legacyStateDir string) bool {
	return CanFallbackToLegacyPolicy(stateDir, legacyStateDir) || CanFallbackToLegacyPrefs(stateDir, legacyStateDir)
}

// LegacyStateDirFor returns the legacy ~/.cdpproxy path ONLY when stateDir is the
// canonical ~/.browserleash directory for homeDir, keeping custom --state-dir and
// isolated test directories strictly independent.
func LegacyStateDirFor(stateDir, homeDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	home := strings.TrimSpace(homeDir)
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return ""
		}
	}
	canonicalPrimary := filepath.Join(home, ".browserleash")
	if !sameCleanFilePath(dir, canonicalPrimary) {
		return ""
	}
	return filepath.Join(home, ".cdpproxy")
}

// LoadProtectionMode safely loads the saved protection mode from stateDir.
// Returns (mode, true, nil) when a valid saved preference ("look_only", "ask_risky", or
// "safe_assist") is present. If the file does not exist, returns (DefaultProtectionMode, false, nil).
// On symlink, corrupt JSON, oversized file, or unknown/unsafe mode, fails closed to ModeLookOnly.
func LoadProtectionMode(stateDir string) (policy.Mode, bool, error) {
	return LoadProtectionModeWithLegacyFallback(stateDir, "")
}

// LoadProtectionModeWithLegacyFallback safely loads the saved protection mode from stateDir,
// falling back to legacyStateDir (e.g. ~/.cdpproxy) only when the primary file has no
// protection mode and primary stateDir has not already been marked migrated.
// Any corrupt, oversized, or symlinked preference file (primary or fallback) strictly fails
// closed to ModeLookOnly.
func LoadProtectionModeWithLegacyFallback(stateDir, legacyStateDir string) (policy.Mode, bool, error) {
	primaryPath := DesktopPrefsPath(stateDir)
	if primaryPath == "" {
		return DefaultProtectionMode, false, nil
	}

	// The migration marker is published last. Check it first so a racing
	// migration cannot pair an old quit-only file with a new marker.
	canFallback := CanFallbackToLegacyPrefs(stateDir, legacyStateDir)
	mode, found, err := loadProtectionModeFile(primaryPath)
	if err != nil {
		return policy.ModeLookOnly, false, err
	}
	if found {
		return mode, true, nil
	}

	if canFallback {
		legacyPath := DesktopPrefsPath(legacyStateDir)
		if legacyPath != "" && !sameCleanFilePath(primaryPath, legacyPath) {
			legacyMode, legacyFound, legacyErr := loadProtectionModeFile(legacyPath)
			if legacyErr != nil {
				return policy.ModeLookOnly, false, legacyErr
			}
			if legacyFound {
				return legacyMode, true, nil
			}
		}
	}

	return DefaultProtectionMode, false, nil
}

func loadProtectionModeFile(path string) (policy.Mode, bool, error) {
	prefs, err := readDesktopPrefs(path)
	if err != nil {
		return policy.ModeLookOnly, false, err
	}
	if prefs.ProtectionMode == "" {
		return DefaultProtectionMode, false, nil
	}
	return policy.Mode(prefs.ProtectionMode), true, nil
}

// LoadQuitBehavior defaults old installations to restore. Unreadable or invalid
// preferences must never silently undo an existing strict preference.
func LoadQuitBehavior(stateDir string) string {
	prefs, err := readDesktopPrefs(DesktopPrefsPath(stateDir))
	if err != nil {
		return QuitBehaviorKeepProtected
	}
	if prefs.QuitBehavior == "" {
		return QuitBehaviorRestoreOnQuit
	}
	return prefs.QuitBehavior
}

func readDesktopPrefs(path string) (DesktopPrefs, error) {
	lfi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return DesktopPrefs{}, nil
	}
	if err != nil {
		return DesktopPrefs{}, fmt.Errorf("stat desktop prefs: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return DesktopPrefs{}, ErrPrefsSymlink
	}
	if lfi.Size() > maxDesktopPrefsBytes {
		return DesktopPrefs{}, fmt.Errorf("desktop prefs file exceeds %d bytes", maxDesktopPrefsBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return DesktopPrefs{}, fmt.Errorf("open desktop prefs: %w", err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return DesktopPrefs{}, fmt.Errorf("stat open desktop prefs: %w", err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return DesktopPrefs{}, ErrPrefsSymlink
	}

	data, err := io.ReadAll(io.LimitReader(f, maxDesktopPrefsBytes+1))
	if err != nil {
		return DesktopPrefs{}, fmt.Errorf("read desktop prefs: %w", err)
	}
	if len(data) > maxDesktopPrefsBytes {
		return DesktopPrefs{}, fmt.Errorf("desktop prefs file exceeds %d bytes", maxDesktopPrefsBytes)
	}

	return parseStrictDesktopPrefsJSON(data)
}

// MigrateLegacyPolicyIfNeeded performs a safe, atomic, non-clobbering one-time copy of a
// validated regular <legacyStateDir>/policy.yaml into <stateDir>/policy.yaml ONLY when
// primary stateDir has not been marked migrated and primary policy.yaml does not exist yet.
// Symlinks, oversized files, and invalid policies are rejected, concurrent primary creations
// are never clobbered, and the legacy directory is never modified or deleted.
func MigrateLegacyPolicyIfNeeded(stateDir, legacyStateDir string) (bool, error) {
	if !CanFallbackToLegacyPolicy(stateDir, legacyStateDir) {
		return false, nil
	}
	primaryDir := strings.TrimSpace(stateDir)
	legacyDir := strings.TrimSpace(legacyStateDir)
	primaryPath := filepath.Join(primaryDir, "policy.yaml")
	if _, err := os.Lstat(primaryPath); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	legacyPath := filepath.Join(legacyDir, "policy.yaml")
	if _, err := os.Lstat(legacyPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}

	data, _, err := policy.ReadConfigFileSafeBytes(legacyPath)
	if err != nil {
		return false, err
	}
	if _, err := policy.ParseConfigBytes(data); err != nil {
		return false, err
	}

	created, err := writeFileNoClobber(primaryPath, data, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	return created, err
}

// MigrateLegacyStateIfNeeded coordinates one-time, atomic, non-clobbering migration of
// policy.yaml and desktop_prefs.json from legacyStateDir (~/.cdpproxy) into stateDir
// (~/.browserleash) using independent per-file migration markers so a malformed legacy
// desktop_prefs.json can never cause a deleted primary policy.yaml to resurrect legacy rules.
func MigrateLegacyStateIfNeeded(stateDir, legacyStateDir string) {
	primaryDir := strings.TrimSpace(stateDir)
	legacyDir := strings.TrimSpace(legacyStateDir)
	if primaryDir == "" || legacyDir == "" || sameCleanFilePath(primaryDir, legacyDir) {
		return
	}

	needPolicy := CanFallbackToLegacyPolicy(primaryDir, legacyDir)
	needPrefs := CanFallbackToLegacyPrefs(primaryDir, legacyDir)
	if !needPolicy && !needPrefs {
		return
	}

	primaryPolicyExists := pathExistsLstat(filepath.Join(primaryDir, "policy.yaml"))
	_, legacyErr := os.Stat(legacyDir)
	legacyMissing := errors.Is(legacyErr, os.ErrNotExist)
	if needPolicy {
		if primaryPolicyExists {
			_ = MarkLegacyPolicyMigrated(primaryDir)
		} else if !legacyMissing {
			if _, err := MigrateLegacyPolicyIfNeeded(primaryDir, legacyDir); err == nil || pathExistsLstat(filepath.Join(primaryDir, "policy.yaml")) {
				_ = MarkLegacyPolicyMigrated(primaryDir)
			}
		}
	}

	if !needPrefs || (legacyMissing && !pathExistsLstat(DesktopPrefsPath(primaryDir))) {
		return
	}
	// A failed or busy migration leaves fallback enabled. Recheck both the
	// marker and the primary file after acquiring the same lock as writers.
	_ = withDesktopPrefsLock(primaryDir, func(path string) error {
		if !CanFallbackToLegacyPrefs(primaryDir, legacyDir) {
			return nil
		}
		// If another process creates the primary after this check, use
		// no-clobber publication even if our subsequent read sees its file.
		primaryExists := pathExistsLstat(path)
		prefs, err := readDesktopPrefs(path)
		if err != nil {
			return err
		}
		if prefs.ProtectionMode != "" {
			return MarkLegacyPrefsMigrated(primaryDir)
		}
		if legacyMissing {
			return nil
		}
		mode, found, err := loadProtectionModeFile(DesktopPrefsPath(legacyDir))
		if err != nil {
			return err
		}
		if found {
			if primaryExists {
				// A quit-only primary can coexist with a repaired legacy file.
				prefs.ProtectionMode = string(mode)
				if err := replaceDesktopPrefsLocked(path, prefs); err != nil {
					return err
				}
			} else if created, err := createProtectionModeLocked(path, mode); !created || err != nil {
				// A concurrent external creator may have supplied only a
				// quit preference. Never mark its unknown contents migrated.
				return err
			}
		}
		return MarkLegacyPrefsMigrated(primaryDir)
	})
}

func pathExistsLstat(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	_, err := os.Lstat(path)
	return err == nil
}

// SaveProtectionModeIfAbsent atomically creates <stateDir>/desktop_prefs.json with 0600
// permissions ONLY when the file does not already exist, using kernel-atomic non-clobbering
// semantics so concurrent writers saving a newer mode can NEVER be overwritten.
func SaveProtectionModeIfAbsent(stateDir string, mode policy.Mode) (bool, error) {
	var created bool
	err := withDesktopPrefsLock(stateDir, func(path string) error {
		var err error
		created, err = createProtectionModeLocked(path, mode)
		return err
	})
	return created, err
}

func createProtectionModeLocked(path string, mode policy.Mode) (bool, error) {
	payload, err := encodeDesktopPrefsPayload(mode)
	if err != nil {
		return false, err
	}
	created, err := writeFileNoClobber(path, payload, 0o600)
	if errors.Is(err, os.ErrExist) {
		return false, nil
	}
	return created, err
}

// SaveProtectionMode atomically persists one of the three safe guard modes
// ("look_only", "ask_risky", "safe_assist") to <stateDir>/desktop_prefs.json with 0600
// permissions while rejecting symlinks. Temporary Full Access is strictly rejected.
func SaveProtectionMode(stateDir string, mode policy.Mode) error {
	valid, err := policy.ParseMode(string(mode))
	if err != nil {
		return err
	}
	if err := updateDesktopPrefs(stateDir, func(p *DesktopPrefs) { p.ProtectionMode = string(valid) }); err != nil {
		return err
	}
	_ = MarkLegacyPrefsMigrated(stateDir)
	return nil
}

// SaveQuitBehavior uses the running server's state.lock or takes it briefly
// while stopped. Never reacquire a lock held by our own server.
func (s *Server) SaveQuitBehavior(stateDir, behavior string) error {
	if behavior != QuitBehaviorRestoreOnQuit && behavior != QuitBehaviorKeepProtected {
		return fmt.Errorf("unknown quit behavior %q", behavior)
	}
	return s.withStateLock(stateDir, func() error {
		return updateDesktopPrefs(stateDir, func(p *DesktopPrefs) { p.QuitBehavior = behavior })
	})
}

// WithQuitBehavior keeps state.lock held from the authoritative read through
// the decision and restore. A foreign owner never authorizes a cached default.
func (s *Server) WithQuitBehavior(stateDir string, act func(string)) error {
	return s.withStateLock(stateDir, func() error {
		act(LoadQuitBehavior(stateDir))
		return nil
	})
}

func (s *Server) withStateLock(stateDir string, fn func() error) error {
	if DesktopPrefsPath(stateDir) == "" {
		return errors.New("missing state directory")
	}
	if s == nil {
		lock, err := TryAcquireStateLock(stateDir)
		if err != nil {
			return fmt.Errorf("cannot lock the proxy state directory: %w", err)
		}
		defer lock.Release()
		return fn()
	}
	// Pin the OS lock against Release without holding Server.mu across
	// controller code (status and restore both call Server.Addr).
	s.mu.Lock()
	lock := s.stateLock
	s.mu.Unlock()
	if lock == nil || stateDir != s.cfg.StateDir {
		return ErrStateOwnedByLiveProcess
	}
	lock.mu.Lock()
	defer lock.mu.Unlock()
	if lock.f == nil {
		return ErrStateOwnedByLiveProcess
	}
	return fn()
}

// Both first creation (link) and replacement (rename) must serialize with
// every read-modify-write, including writers that do not own state.lock.
func withDesktopPrefsLock(stateDir string, fn func(path string) error) error {
	path := DesktopPrefsPath(stateDir)
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create desktop prefs dir: %w", err)
	}

	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	// Allow short overlapping saves to finish, but never block startup
	// indefinitely on a different process holding the prefs lock.
	deadline := time.Now().Add(time.Second)
	for {
		err := tryLockFile(f)
		if err == nil {
			break
		}
		if !errors.Is(err, ErrStateOwnedByLiveProcess) || time.Now().After(deadline) {
			return fmt.Errorf("preferences busy: %w", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer unlockFile(f)
	return fn(path)
}

func updateDesktopPrefs(stateDir string, change func(*DesktopPrefs)) error {
	return withDesktopPrefsLock(stateDir, func(path string) error {
		prefs, err := readDesktopPrefs(path)
		if err != nil {
			return err
		}
		change(&prefs)
		return replaceDesktopPrefsLocked(path, prefs)
	})
}

func replaceDesktopPrefsLocked(path string, prefs DesktopPrefs) error {
	dir := filepath.Dir(path)
	payload, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmpFile, err := os.CreateTemp(dir, ".desktop_prefs-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp desktop prefs: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("chmod temp desktop prefs: %w", err)
	}
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("write temp desktop prefs: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("sync temp desktop prefs: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp desktop prefs: %w", err)
	}

	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			cleanup()
			return ErrPrefsSymlink
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		cleanup()
		return fmt.Errorf("stat desktop prefs before rename: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("replace desktop prefs: %w", err)
	}
	return nil
}

func encodeDesktopPrefsPayload(mode policy.Mode) ([]byte, error) {
	valid, err := policy.ParseMode(string(mode))
	if err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(DesktopPrefs{ProtectionMode: string(valid)}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode desktop prefs: %w", err)
	}
	return append(payload, '\n'), nil
}

// atomicLinkFile is overridden in unit tests to simulate unsupported hard-link filesystems
// or concurrent replacement right before publication.
var atomicLinkFile = os.Link

// writeFileNoClobber atomically creates path with data and perm ONLY if path does not already
// exist. It writes & fsyncs the full payload into a unique temp file in the same directory,
// then publishes strictly via kernel-atomic os.Link(tmpPath, path) (cleaning up tmpPath on
// both success and error).
//   - If path already exists (os.ErrExist), returns (false, os.ErrExist) without clobbering.
//   - If hard-linking is unsupported on the filesystem, returns (false, err) without creating
//     a partial/truncated file at path so migration cleanly declines and legacy files remain intact.
func writeFileNoClobber(path string, data []byte, perm os.FileMode) (bool, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create dir: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".noclobber-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return false, err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return false, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return false, err
	}
	if err := tmpFile.Close(); err != nil {
		return false, err
	}

	if err := atomicLinkFile(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, os.ErrExist
		}
		return false, err
	}
	return true, nil
}

// A quit-only preference must not pin the guard mode or override policy.yaml.
// Reject duplicate, unknown and noncanonical keys and values as before.
func parseStrictDesktopPrefsJSON(data []byte) (DesktopPrefs, error) {
	var prefs DesktopPrefs
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return prefs, errors.New("parse desktop prefs: expected JSON object")
	}
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] {
			return prefs, errors.New("parse desktop prefs: invalid or duplicate key")
		}
		seen[key] = true
		tok, err = dec.Token()
		value, ok := tok.(string)
		if err != nil || !ok {
			return prefs, fmt.Errorf("parse desktop prefs: %s must be a string", key)
		}
		switch key {
		case "protection_mode":
			if _, err := policy.ParseMode(value); err != nil {
				return prefs, fmt.Errorf("parse desktop prefs: %w", err)
			}
			prefs.ProtectionMode = value
		case "quit_behavior":
			if value != "" && value != QuitBehaviorRestoreOnQuit && value != QuitBehaviorKeepProtected {
				return prefs, errors.New("parse desktop prefs: invalid quit_behavior")
			}
			prefs.QuitBehavior = value
		default:
			return prefs, fmt.Errorf("parse desktop prefs: unexpected key %q", key)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(seen) == 0 {
		return prefs, errors.New("parse desktop prefs: expected nonempty object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return prefs, errors.New("parse desktop prefs: unexpected trailing content")
	}
	return prefs, nil
}

func sameCleanFilePath(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return false
	}
	absA, errA := filepath.Abs(filepath.Clean(ta))
	absB, errB := filepath.Abs(filepath.Clean(tb))
	if errA != nil || errB != nil {
		return filepath.Clean(ta) == filepath.Clean(tb)
	}
	if absA == absB {
		return true
	}
	evalA, errEA := filepath.EvalSymlinks(absA)
	evalB, errEB := filepath.EvalSymlinks(absB)
	if errEA == nil && errEB == nil {
		return evalA == evalB
	}
	return false
}
