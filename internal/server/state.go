package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrStateOwnedByLiveProcess is returned when another live BrowserLeash instance already owns
// <state-dir>/state.lock or <state-dir>/state.json.
var ErrStateOwnedByLiveProcess = errors.New("another live BrowserLeash process already owns state.json")

// RuntimeState is persisted to <state-dir>/state.json with 0600 permissions so CLI
// subcommands (lock, unlock, status, audit, reload, mcp-config) can authenticate cleanly.
type RuntimeState struct {
	PID          int       `json:"pid"`
	InstanceID   string    `json:"instance_id,omitempty"`
	ListenAddr   string    `json:"listen_addr"`
	ControlToken string    `json:"control_token"`
	RequireToken bool      `json:"require_token"`
	ClientToken  string    `json:"client_token,omitempty"`
	StartedAt    time.Time `json:"started_at"`
}

// DefaultStateDir returns ~/.browserleash.
func DefaultStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".browserleash"), nil
}

// LegacyStateDir returns the previous ~/.cdpproxy directory used before the
// BrowserLeash rebrand so existing preferences and custom policy rules can be
// read transparently without losing saved user settings.
func LegacyStateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".cdpproxy"), nil
}

// StateFilePath returns <stateDir>/state.json.
func StateFilePath(stateDir string) string {
	return filepath.Join(stateDir, "state.json")
}

// StateLockPath returns <stateDir>/state.lock.
func StateLockPath(stateDir string) string {
	return filepath.Join(stateDir, "state.lock")
}

// StateLock holds an OS-backed exclusive file lock (flock on Unix, LockFileEx on Windows)
// on <stateDir>/state.lock for the lifetime of an active BrowserLeash server.
// The lockfile itself is NEVER unlinked, eliminating pathname unlink races and stale locks.
type StateLock struct {
	mu sync.Mutex
	f  *os.File
}

// Release unlocks and closes the underlying OS file descriptor (without unlinking state.lock).
func (l *StateLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	f := l.f
	l.f = nil
	l.mu.Unlock()
	if f == nil {
		return nil
	}
	_ = unlockFile(f)
	return f.Close()
}

// TryAcquireStateLock opens <stateDir>/state.lock (O_CREATE|O_RDWR, 0600) without ever unlinking it
// and acquires a non-blocking OS-backed exclusive lock on the file descriptor.
// Returns ErrStateOwnedByLiveProcess if another live instance holds the lock.
func TryAcquireStateLock(stateDir string) (*StateLock, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	lockPath := StateLockPath(stateDir)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open state lock: %w", err)
	}
	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		if errors.Is(err, ErrStateOwnedByLiveProcess) {
			return nil, ErrStateOwnedByLiveProcess
		}
		return nil, fmt.Errorf("lock state file: %w", err)
	}
	return &StateLock{f: f}, nil
}

// ClaimStateLock acquires the OS-backed exclusive state lock, refuses to overwrite state.json
// if a different live PID already owns it, atomically writes st with 0600 permissions, and
// returns the held *StateLock for the caller to keep for the lifetime of the server.
func ClaimStateLock(stateDir string, st RuntimeState) (*StateLock, error) {
	lock, err := TryAcquireStateLock(stateDir)
	if err != nil {
		return nil, err
	}
	if existing, readErr := ReadState(stateDir); readErr == nil {
		if existing.PID > 0 && existing.PID != st.PID && IsProcessAlive(existing.PID) {
			_ = lock.Release()
			return nil, fmt.Errorf("%w (pid=%d)", ErrStateOwnedByLiveProcess, existing.PID)
		}
	}
	if err := WriteState(stateDir, st); err != nil {
		_ = lock.Release()
		return nil, err
	}
	return lock, nil
}

// ClaimState acquires the OS-backed state lock, validates ownership, writes st, and releases the lock.
// Prefer ClaimStateLock when the caller should hold ownership for a server's entire lifetime.
func ClaimState(stateDir string, st RuntimeState) error {
	lock, err := ClaimStateLock(stateDir, st)
	if err != nil {
		return err
	}
	return lock.Release()
}

// GenerateToken produces a cryptographically random 256-bit (32-byte) hex token.
func GenerateToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// WriteState atomically writes RuntimeState to <stateDir>/state.json with 0600 permissions.
func WriteState(stateDir string, st RuntimeState) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	target := StateFilePath(stateDir)
	tmpFile, err := os.CreateTemp(stateDir, "state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		cleanup()
		return fmt.Errorf("install state file: %w", err)
	}
	return nil
}

// ReadState reads RuntimeState from <stateDir>/state.json.
func ReadState(stateDir string) (RuntimeState, error) {
	data, err := os.ReadFile(StateFilePath(stateDir))
	if err != nil {
		return RuntimeState{}, err
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return RuntimeState{}, fmt.Errorf("parse state file: %w", err)
	}
	return st, nil
}

// removeStateIfOwnedLocked removes <stateDir>/state.json assuming the caller already holds state.lock.
func removeStateIfOwnedLocked(stateDir string, pid int, wantID string) {
	st, err := ReadState(stateDir)
	if err != nil || st.PID != pid {
		return
	}
	if wantID != "" && st.InstanceID != wantID {
		return
	}
	_ = os.Remove(StateFilePath(stateDir))
}

// RemoveStateIfOwned removes <stateDir>/state.json only if it can acquire the OS-backed state lock
// and the recorded PID (and optional InstanceID) match. If another live instance holds state.lock,
// it refuses to touch state.json.
func RemoveStateIfOwned(stateDir string, pid int, instanceID ...string) {
	if _, err := os.Stat(StateFilePath(stateDir)); os.IsNotExist(err) {
		return
	}
	wantID := ""
	if len(instanceID) > 0 {
		wantID = instanceID[0]
	}
	lock, err := TryAcquireStateLock(stateDir)
	if err != nil {
		return
	}
	defer func() { _ = lock.Release() }()
	removeStateIfOwnedLocked(stateDir, pid, wantID)
}
