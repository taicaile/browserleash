//go:build windows

package controller

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	configFileLockTimeout       = 2 * time.Second
	replaceFileWriteThrough     = 0x00000001
	replaceFileIgnoreMergeError = 0x00000002
)

var (
	errConfigLockTimeout = errors.New("timed out waiting for config file lock")
	kernel32DLL          = windows.NewLazySystemDLL("kernel32.dll")
	procReplaceFileW     = kernel32DLL.NewProc("ReplaceFileW")
)

func replaceFileWindows(replacedPath, replacementPath, backupPath string) error {
	if err := procReplaceFileW.Find(); err != nil {
		return err
	}
	pReplaced, err := windows.UTF16PtrFromString(replacedPath)
	if err != nil {
		return err
	}
	pReplacement, err := windows.UTF16PtrFromString(replacementPath)
	if err != nil {
		return err
	}
	pBackup, err := windows.UTF16PtrFromString(backupPath)
	if err != nil {
		return err
	}
	r1, _, callErr := procReplaceFileW.Call(
		uintptr(unsafe.Pointer(pReplaced)),
		uintptr(unsafe.Pointer(pReplacement)),
		uintptr(unsafe.Pointer(pBackup)),
		uintptr(replaceFileWriteThrough|replaceFileIgnoreMergeError),
		0,
		0,
	)
	if r1 == 0 {
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return callErr
		}
		return errors.New("ReplaceFileW failed")
	}
	return nil
}

type configFileIdentity struct {
	existed     bool
	size        int64
	modTimeNano int64
	perm        os.FileMode
	hash        [32]byte
}

func (a configFileIdentity) matches(b configFileIdentity) bool {
	if a.existed != b.existed {
		return false
	}
	if !a.existed {
		return true
	}
	return a.size == b.size &&
		a.modTimeNano == b.modTimeNano &&
		a.hash == b.hash
}

type pinnedWindowsParent struct {
	root *os.Root
	info os.FileInfo
}

func (p *pinnedWindowsParent) Close() {
	if p != nil && p.root != nil {
		_ = p.root.Close()
		p.root = nil
	}
}

func resolveTrustedWindowsBase(homeDir, targetDir, displayPath string) (string, string, error) {
	cleanHome := filepath.Clean(homeDir)
	cleanDir := filepath.Clean(targetDir)
	if cleanHome == "" || cleanHome == "." {
		return "", "", errors.New("home directory is empty")
	}

	if rel, err := filepath.Rel(cleanHome, cleanDir); err == nil &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return cleanHome, rel, nil
	}

	if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
		cleanAppData := filepath.Clean(appData)
		if rel, err := filepath.Rel(cleanAppData, cleanDir); err == nil &&
			rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return cleanAppData, rel, nil
		}
	}

	return "", "", fmt.Errorf("refusing to access directory outside home for %s", displayPath)
}

// openPinnedParentRoot opens a trusted base root (homeDir or %APPDATA%) via os.OpenRoot and
// walks/creates every subdirectory component strictly relative to that pinned handle with
// symlink/reparse checks, eliminating any gap between path verification and directory pinning.
func openPinnedParentRoot(homeDir, targetPath, displayPath string, createMissing bool) (*pinnedWindowsParent, error) {
	baseDir, rel, err := resolveTrustedWindowsBase(homeDir, filepath.Dir(targetPath), displayPath)
	if err != nil {
		return nil, err
	}

	curRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !createMissing {
			return nil, errParentDirMissing
		}
		return nil, fmt.Errorf("could not open base directory for %s: %w", displayPath, err)
	}

	if rel != "." {
		for _, part := range strings.Split(rel, string(os.PathSeparator)) {
			if part == "" || part == "." {
				continue
			}
			fi, statErr := curRoot.Lstat(part)
			if errors.Is(statErr, os.ErrNotExist) {
				if !createMissing {
					_ = curRoot.Close()
					return nil, errParentDirMissing
				}
				if mkErr := curRoot.Mkdir(part, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					_ = curRoot.Close()
					return nil, fmt.Errorf("could not create config directory for %s: %w", displayPath, mkErr)
				}
				fi, statErr = curRoot.Lstat(part)
			}
			if statErr != nil {
				_ = curRoot.Close()
				return nil, fmt.Errorf("could not access directory for %s: %w", displayPath, statErr)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				_ = curRoot.Close()
				return nil, fmt.Errorf("refusing to follow symlinked directory in %s — edit manually or use Copy config", displayPath)
			}
			if !fi.IsDir() {
				_ = curRoot.Close()
				return nil, fmt.Errorf("parent path for %s is not a directory — use Copy config instead", displayPath)
			}
			nextRoot, openErr := curRoot.OpenRoot(part)
			_ = curRoot.Close()
			if openErr != nil {
				return nil, fmt.Errorf("could not pin config directory for %s: %w", displayPath, openErr)
			}
			curRoot = nextRoot
		}
	}

	info, err := curRoot.Stat(".")
	if err != nil {
		_ = curRoot.Close()
		return nil, fmt.Errorf("could not inspect directory for %s: %w", displayPath, err)
	}
	return &pinnedWindowsParent{root: curRoot, info: info}, nil
}

// verifyPinnedParentStillLive re-walks from the trusted base root with reparse/symlink checks
// and confirms os.SameFile matches our pinned directory handle.
func verifyPinnedParentStillLive(homeDir, targetPath, displayPath string, pinned *pinnedWindowsParent) error {
	live, err := openPinnedParentRoot(homeDir, targetPath, displayPath, false)
	if err != nil {
		if errors.Is(err, errParentDirMissing) {
			return fmt.Errorf("parent directory for %s was removed while saving. Please retry", displayPath)
		}
		return err
	}
	defer live.Close()
	if !os.SameFile(pinned.info, live.info) {
		return fmt.Errorf("parent directory for %s changed while saving — refusing to overwrite; please retry", displayPath)
	}
	return nil
}

func regularFileExistsInSafeParent(homeDir, absPath, displayPath string) bool {
	pinned, err := openPinnedParentRoot(homeDir, absPath, displayPath, false)
	if err != nil {
		return false
	}
	defer pinned.Close()
	fi, err := pinned.root.Lstat(filepath.Base(absPath))
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular()
}

func readRegularFileInRoot(root *os.Root, baseName, displayPath string) ([]byte, configFileIdentity, error) {
	fi, err := root.Lstat(baseName)
	if errors.Is(err, os.ErrNotExist) {
		return nil, configFileIdentity{existed: false, perm: 0o600}, nil
	}
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not access %s: %w", displayPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, configFileIdentity{}, fmt.Errorf("refusing to follow symlink at %s — edit the target file directly or use Copy config", displayPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, configFileIdentity{}, fmt.Errorf("%s is not a regular file — use Copy config instead", displayPath)
	}
	if fi.Size() > maxToolConfigBytes {
		return nil, configFileIdentity{}, fmt.Errorf("%s is too large to auto-edit safely — use Copy config instead", displayPath)
	}

	f, err := root.Open(baseName)
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not read %s: %w", displayPath, err)
	}
	defer f.Close()

	openFI, err := f.Stat()
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not inspect %s: %w", displayPath, err)
	}
	if !openFI.Mode().IsRegular() {
		return nil, configFileIdentity{}, fmt.Errorf("%s is not a regular file — use Copy config instead", displayPath)
	}
	if openFI.Size() > maxToolConfigBytes {
		return nil, configFileIdentity{}, fmt.Errorf("%s is too large to auto-edit safely — use Copy config instead", displayPath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxToolConfigBytes+1))
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not read %s: %w", displayPath, err)
	}
	if int64(len(data)) > maxToolConfigBytes {
		return nil, configFileIdentity{}, fmt.Errorf("%s is too large to auto-edit safely — use Copy config instead", displayPath)
	}

	return data, configFileIdentity{
		existed:     true,
		size:        openFI.Size(),
		modTimeNano: openFI.ModTime().UnixNano(),
		perm:        openFI.Mode().Perm(),
		hash:        sha256.Sum256(data),
	}, nil
}

func readRegularConfigFileSafe(homeDir, absPath, displayPath string) ([]byte, configFileIdentity, error) {
	pinned, err := openPinnedParentRoot(homeDir, absPath, displayPath, false)
	if err != nil {
		if errors.Is(err, errParentDirMissing) {
			return nil, configFileIdentity{existed: false, perm: 0o600}, nil
		}
		return nil, configFileIdentity{}, err
	}
	defer pinned.Close()
	return readRegularFileInRoot(pinned.root, filepath.Base(absPath), displayPath)
}

// readCandidateBackupsSafe safely reads all existing regular backup candidates
// (.browserleash.bak first, then legacy .cdpproxy.bak) relative to a pinned *os.Root
// without following symlinks.
func readCandidateBackupsSafe(homeDir, absPath, displayPath string) []backupCandidate {
	pinned, err := openPinnedParentRoot(homeDir, absPath, displayPath, false)
	if err != nil {
		return nil
	}
	defer pinned.Close()

	baseName := filepath.Base(absPath)
	var out []backupCandidate
	for _, suffix := range []string{".browserleash.bak", ".cdpproxy.bak"} {
		data, id, readErr := readRegularFileInRoot(pinned.root, baseName+suffix, displayPath+suffix)
		if readErr != nil {
			out = append(out, backupCandidate{suffix: suffix})
		} else if id.existed {
			out = append(out, backupCandidate{
				suffix:      suffix,
				data:        data,
				modTimeNano: id.modTimeNano,
				hashHex:     hex.EncodeToString(id.hash[:]),
			})
		}
	}
	return out
}

func ensureNotSymlinkOrSpecialInRoot(root *os.Root, baseName, displayPath string) error {
	fi, err := root.Lstat(baseName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not access %s: %w", displayPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink at %s — remove the symlink or use Copy config", displayPath)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite special file at %s — use Copy config instead", displayPath)
	}
	return nil
}

func acquireWinLockBounded(f *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	handle := windows.Handle(f.Fd())
	for {
		var ol windows.Overlapped
		err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return err
		}
		if time.Now().After(deadline) {
			return errConfigLockTimeout
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func openAndLockFileInRoot(root *os.Root, lockName, displayPath string, timeout time.Duration) (*os.File, error) {
	if err := ensureNotSymlinkOrSpecialInRoot(root, lockName, displayPath); err != nil {
		return nil, err
	}
	f, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("could not open lock file for %s: %w", displayPath, err)
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to use special file at lock file for %s — use Copy config instead", displayPath)
	}
	if err := acquireWinLockBounded(f, timeout); err != nil {
		_ = f.Close()
		if errors.Is(err, errConfigLockTimeout) {
			return nil, fmt.Errorf("%s is currently being modified by another process. Please try again", displayPath)
		}
		return nil, fmt.Errorf("could not lock %s: %w", displayPath, err)
	}
	return f, nil
}

func randomTempName(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func writeTempFileInRoot(root *os.Root, prefix string, content []byte, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = 0o600
	}
	for attempt := 0; attempt < 32; attempt++ {
		name, err := randomTempName(prefix)
		if err != nil {
			return "", err
		}
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		cleanup := true
		defer func() {
			if cleanup {
				_ = root.Remove(name)
			}
		}()

		if _, err := f.Write(content); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		cleanup = false
		return name, nil
	}
	return "", errors.New("could not allocate temporary file")
}

func transactionalSaveConfigFile(
	homeDir string,
	absPath string,
	displayPath string,
	backupDisplay string,
	transform func(existing []byte) ([]byte, error),
	afterBackupHook func(),
	beforeCommitHook func(),
	afterSwapMismatchHook func(),
) (bool, error) {
	return transactionalModifyConfigFile(
		homeDir,
		absPath,
		displayPath,
		backupDisplay,
		transactionalSaveOptions{
			createIfMissing: true,
			createBackup:    true,
		},
		func(existing []byte, _ bool) ([]byte, error) {
			return transform(existing)
		},
		afterBackupHook,
		beforeCommitHook,
		afterSwapMismatchHook,
	)
}

func transactionalModifyConfigFile(
	homeDir string,
	absPath string,
	displayPath string,
	backupDisplay string,
	opts transactionalSaveOptions,
	transform func(existing []byte, existed bool) ([]byte, error),
	afterBackupHook func(),
	beforeCommitHook func(),
	afterSwapMismatchHook func(),
) (bool, error) {
	baseName := filepath.Base(absPath)
	lockName := baseName + ".cdpproxy.lock"
	backupName := baseName + ".browserleash.bak"

	// 1. Pin parent directory handle strictly from trusted root (os.OpenRoot(homeDir) -> OpenRoot per segment).
	pinned, err := openPinnedParentRoot(homeDir, absPath, displayPath, opts.createIfMissing)
	if err != nil {
		if errors.Is(err, errParentDirMissing) && !opts.createIfMissing {
			_, tErr := transform(nil, false)
			if tErr == nil || errors.Is(tErr, errConfigNoOp) {
				return false, nil
			}
			return false, tErr
		}
		return false, err
	}
	defer pinned.Close()

	// Avoid creating a lock in an empty, potentially read-only tool directory.
	if !opts.createIfMissing {
		absent := true
		for _, name := range []string{baseName, lockName, backupName, baseName + ".cdpproxy.bak"} {
			if _, err := pinned.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				absent = false
				break
			}
		}
		if absent {
			_, err := transform(nil, false)
			if errors.Is(err, errConfigNoOp) {
				err = nil
			}
			return false, err
		}
	}

	// 2. Acquire stable per-target lockfile inside the pinned root BEFORE reading.
	lockFile, err := openAndLockFileInRoot(pinned.root, lockName, displayPath, configFileLockTimeout)
	if err != nil {
		return false, err
	}
	defer func() {
		var ol windows.Overlapped
		_ = windows.UnlockFileEx(windows.Handle(lockFile.Fd()), 0, 1, 0, &ol)
		_ = lockFile.Close()
	}()

	if opts.writesBlocked() {
		return false, errToolMutationsLockedOut
	}
	// 3. Read & fingerprint target strictly inside pinned.root.
	existingBytes, origID, err := readRegularFileInRoot(pinned.root, baseName, displayPath)
	if err != nil {
		return false, err
	}

	// 4. Parse, transform, and strictly validate the merged output.
	updatedBytes, err := transform(existingBytes, origID.existed)
	if err != nil {
		if errors.Is(err, errConfigNoOp) {
			return false, nil
		}
		return false, err
	}

	if opts.writesBlocked() {
		return false, errToolMutationsLockedOut
	}
	if len(updatedBytes) > maxToolConfigBytes {
		return false, fmt.Errorf("updated %s would exceed the tool configuration size limit", displayPath)
	}
	writePerm := origID.perm
	if !origID.existed || writePerm == 0 {
		writePerm = 0o600
	}

	// 5. Stage and completely flush temp file inside pinned.root first (never expose an unfinished empty file!).
	targetTmpName, err := writeTempFileInRoot(pinned.root, ".cdpproxy-tmp-", updatedBytes, writePerm)
	if err != nil {
		return false, fmt.Errorf("could not stage %s: %w", displayPath, err)
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = pinned.root.Remove(targetTmpName)
		}
	}()

	// 6A. New file creation (P2 #5): publish the completely flushed staged file atomically WITHOUT
	//     replacing an existing target via pinned.root.Link (CreateHardLinkW), then remove temp.
	if !origID.existed {
		if !opts.createIfMissing {
			return false, nil
		}
		if beforeCommitHook != nil {
			beforeCommitHook()
		}
		if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
			return false, err
		}
		if opts.writesBlocked() {
			return false, errToolMutationsLockedOut
		}
		if err := pinned.root.Link(targetTmpName, baseName); err != nil {
			if errors.Is(err, os.ErrExist) {
				return false, fmt.Errorf("%s was created by another process while saving. Your file was preserved; please click Auto-Connect again", displayPath)
			}
			return false, fmt.Errorf("could not publish %s: %w", displayPath, err)
		}
		_ = pinned.root.Remove(targetTmpName)
		removeTmp = false
		return opts.committed(false)
	}

	// 6B. Existing file update: verify live parent & target identity before backup and before publish.
	if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
		return false, err
	}
	if _, curID, err := readRegularFileInRoot(pinned.root, baseName, displayPath); err != nil {
		return false, err
	} else if !curID.matches(origID) {
		return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
	}

	backupWritten := false
	shouldBackup := opts.createBackup && (opts.skipBackup == nil || !*opts.skipBackup)
	if shouldBackup {
		if err := ensureNotSymlinkOrSpecialInRoot(pinned.root, backupName, backupDisplay); err != nil {
			return false, err
		}
		bakTmpName, err := writeTempFileInRoot(pinned.root, ".cdpproxy-bak-tmp-", existingBytes, origID.perm)
		if err != nil {
			return false, fmt.Errorf("could not create backup %s: %w", backupDisplay, err)
		}
		if err := ensureNotSymlinkOrSpecialInRoot(pinned.root, backupName, backupDisplay); err != nil {
			_ = pinned.root.Remove(bakTmpName)
			return false, err
		}
		if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
			_ = pinned.root.Remove(bakTmpName)
			return false, err
		}
		if opts.writesBlocked() {
			_ = pinned.root.Remove(bakTmpName)
			return false, errToolMutationsLockedOut
		}
		if err := pinned.root.Rename(bakTmpName, backupName); err != nil {
			_ = pinned.root.Remove(bakTmpName)
			return false, fmt.Errorf("could not create backup %s: %w", backupDisplay, err)
		}
		backupWritten = true
	}

	if afterBackupHook != nil {
		afterBackupHook()
	}

	if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
		return false, err
	}
	if _, liveID, err := readRegularFileInRoot(pinned.root, baseName, displayPath); err != nil {
		return false, err
	} else if !liveID.matches(origID) {
		return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
	}

	if beforeCommitHook != nil {
		beforeCommitHook()
	}

	// P1.3 / P1.6: Use Windows ReplaceFileW with an explicit displaced-backup path and full
	// partial-failure (1176/1177) recovery so concurrent edits are NEVER lost.
	if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
		return false, err
	}
	parentDir := filepath.Dir(absPath)
	stagedHash := sha256.Sum256(updatedBytes)
	removeTmp = false
	ok, err := commitExistingWithReplaceFile(
		pinned.root,
		baseName,
		displayPath,
		targetTmpName,
		origID.size,
		origID.hash,
		stagedHash,
		func(targetName, replacementName, backupName string) error {
			// A second call rolls back a displaced edit and must always run.
			if replacementName == targetTmpName && opts.writesBlocked() {
				return errToolMutationsLockedOut
			}
			return replaceFileWindows(
				filepath.Join(parentDir, targetName),
				filepath.Join(parentDir, replacementName),
				filepath.Join(parentDir, backupName),
			)
		},
		afterSwapMismatchHook,
	)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	return opts.committed(backupWritten)
}
