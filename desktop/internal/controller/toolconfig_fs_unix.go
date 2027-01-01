//go:build !windows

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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const configFileLockTimeout = 2 * time.Second

var (
	errConfigLockTimeout = errors.New("timed out waiting for config file lock")
	renameSwapAtFn       = renameSwapAt
)

type configFileIdentity struct {
	existed     bool
	dev         uint64
	ino         uint64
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
	return a.dev == b.dev &&
		a.ino == b.ino &&
		a.size == b.size &&
		a.modTimeNano == b.modTimeNano &&
		a.hash == b.hash
}

type pinnedParentDir struct {
	fd  int
	dev uint64
	ino uint64
}

func (p *pinnedParentDir) Close() {
	if p != nil && p.fd >= 0 {
		_ = unix.Close(p.fd)
		p.fd = -1
	}
}

// openPinnedParentDir walks every path component from homeDir to filepath.Dir(targetPath)
// using O_DIRECTORY|O_NOFOLLOW via openat(2), pinning an open directory file descriptor and
// recording its (dev, ino) identity so symlink swaps cannot redirect subsequent operations.
func openPinnedParentDir(homeDir, targetPath, displayPath string, createMissing bool) (*pinnedParentDir, error) {
	cleanHome := filepath.Clean(homeDir)
	cleanDir := filepath.Clean(filepath.Dir(targetPath))
	if cleanHome == "" || cleanHome == "." {
		return nil, errors.New("home directory is empty")
	}

	rel, err := filepath.Rel(cleanHome, cleanDir)
	if err != nil {
		return nil, fmt.Errorf("could not verify directory for %s", displayPath)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("refusing to access directory outside home for %s", displayPath)
	}

	curFD, err := unix.Open(cleanHome, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) && !createMissing {
			return nil, errParentDirMissing
		}
		return nil, fmt.Errorf("could not open home directory for %s: %w", displayPath, err)
	}

	if rel != "." {
		for _, part := range strings.Split(rel, string(os.PathSeparator)) {
			if part == "" || part == "." {
				continue
			}
			nextFD, openErr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if errors.Is(openErr, unix.ENOENT) {
				if !createMissing {
					_ = unix.Close(curFD)
					return nil, errParentDirMissing
				}
				if mkErr := unix.Mkdirat(curFD, part, 0o700); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
					_ = unix.Close(curFD)
					return nil, fmt.Errorf("could not create config directory for %s: %w", displayPath, mkErr)
				}
				nextFD, openErr = unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			}
			if openErr != nil {
				_ = unix.Close(curFD)
				if errors.Is(openErr, unix.ELOOP) {
					return nil, fmt.Errorf("refusing to follow symlinked directory in %s — edit manually or use Copy config", displayPath)
				}
				if errors.Is(openErr, unix.ENOTDIR) {
					return nil, fmt.Errorf("parent path for %s is not a directory — use Copy config instead", displayPath)
				}
				return nil, fmt.Errorf("could not access directory for %s: %w", displayPath, openErr)
			}
			_ = unix.Close(curFD)
			curFD = nextFD
		}
	}

	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		_ = unix.Close(curFD)
		return nil, fmt.Errorf("could not inspect directory for %s: %w", displayPath, err)
	}
	return &pinnedParentDir{
		fd:  curFD,
		dev: uint64(st.Dev),
		ino: uint64(st.Ino),
	}, nil
}

// verifyPinnedParentStillLive re-walks homeDir -> parentDir with O_NOFOLLOW and confirms
// the live directory entry still points to the exact same (dev, ino) pinned earlier.
func verifyPinnedParentStillLive(homeDir, targetPath, displayPath string, pinned *pinnedParentDir) error {
	cur, err := openPinnedParentDir(homeDir, targetPath, displayPath, false)
	if err != nil {
		if errors.Is(err, errParentDirMissing) {
			return fmt.Errorf("parent directory for %s was removed while saving. Please retry", displayPath)
		}
		return err
	}
	defer cur.Close()
	if cur.dev != pinned.dev || cur.ino != pinned.ino {
		return fmt.Errorf("parent directory for %s changed while saving — refusing to overwrite; please retry", displayPath)
	}
	return nil
}

func regularFileExistsInSafeParent(homeDir, absPath, displayPath string) bool {
	pinned, err := openPinnedParentDir(homeDir, absPath, displayPath, false)
	if err != nil {
		return false
	}
	defer pinned.Close()
	var st unix.Stat_t
	if err := unix.Fstatat(pinned.fd, filepath.Base(absPath), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	return (st.Mode & unix.S_IFMT) == unix.S_IFREG
}

// openRegularFileAt opens a file relative to a pinned parent directory fd using
// O_NOFOLLOW|O_NONBLOCK so symlinks are refused and FIFOs/devices never hang.
func openRegularFileAt(dirFD int, name, displayPath string) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink at %s — edit the target file directly or use Copy config", displayPath)
		}
		if errors.Is(err, unix.ENXIO) {
			return nil, fmt.Errorf("%s is not a regular file — use Copy config instead", displayPath)
		}
		return nil, fmt.Errorf("could not open %s: %w", displayPath, err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("could not inspect %s: %w", displayPath, err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file — use Copy config instead", displayPath)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func readRegularFileAt(dirFD int, name, displayPath string) ([]byte, configFileIdentity, error) {
	f, err := openRegularFileAt(dirFD, name, displayPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, configFileIdentity{existed: false, perm: 0o600}, nil
	}
	if err != nil {
		return nil, configFileIdentity{}, err
	}
	defer f.Close()

	return readOpenRegularFile(f, displayPath)
}

func readRegularConfigFileSafe(homeDir, absPath, displayPath string) ([]byte, configFileIdentity, error) {
	pinned, err := openPinnedParentDir(homeDir, absPath, displayPath, false)
	if err != nil {
		if errors.Is(err, errParentDirMissing) {
			return nil, configFileIdentity{existed: false, perm: 0o600}, nil
		}
		return nil, configFileIdentity{}, err
	}
	defer pinned.Close()

	return readRegularFileAt(pinned.fd, filepath.Base(absPath), displayPath)
}

// readCandidateBackupsSafe safely reads all existing regular backup candidates
// (.browserleash.bak first, then legacy .cdpproxy.bak) relative to a pinned parent
// directory with O_NOFOLLOW, rejecting symlinks and special files.
func readCandidateBackupsSafe(homeDir, absPath, displayPath string) []backupCandidate {
	pinned, err := openPinnedParentDir(homeDir, absPath, displayPath, false)
	if err != nil {
		return nil
	}
	defer pinned.Close()

	baseName := filepath.Base(absPath)
	var out []backupCandidate
	for _, suffix := range []string{".browserleash.bak", ".cdpproxy.bak"} {
		data, id, readErr := readRegularFileAt(pinned.fd, baseName+suffix, displayPath+suffix)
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

func readOpenRegularFile(f *os.File, displayPath string) ([]byte, configFileIdentity, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not inspect %s: %w", displayPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, configFileIdentity{}, fmt.Errorf("%s is not a regular file — use Copy config instead", displayPath)
	}
	if fi.Size() > maxToolConfigBytes {
		return nil, configFileIdentity{}, fmt.Errorf("%s is too large to auto-edit safely — use Copy config instead", displayPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxToolConfigBytes+1))
	if err != nil {
		return nil, configFileIdentity{}, fmt.Errorf("could not read %s: %w", displayPath, err)
	}
	if int64(len(data)) > maxToolConfigBytes {
		return nil, configFileIdentity{}, fmt.Errorf("%s is too large to auto-edit safely — use Copy config instead", displayPath)
	}

	id := configFileIdentity{
		existed:     true,
		size:        fi.Size(),
		modTimeNano: fi.ModTime().UnixNano(),
		perm:        fi.Mode().Perm(),
		hash:        sha256.Sum256(data),
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		id.dev = uint64(st.Dev)
		id.ino = uint64(st.Ino)
	}
	return data, id, nil
}

func ensureNotSymlinkOrSpecialAt(dirFD int, name, displayPath string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not access %s: %w", displayPath, err)
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return fmt.Errorf("refusing to overwrite symlink at %s — remove the symlink or use Copy config", displayPath)
	case unix.S_IFREG:
		return nil
	default:
		return fmt.Errorf("refusing to overwrite special file at %s — use Copy config instead", displayPath)
	}
}

func acquireFlockBounded(fd int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return err
		}
		if time.Now().After(deadline) {
			return errConfigLockTimeout
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func openAndLockFileAt(dirFD int, lockName, displayPath string, timeout time.Duration) (int, error) {
	fd, err := unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return -1, fmt.Errorf("refusing to follow symlink at lock file for %s — use Copy config instead", displayPath)
		}
		if errors.Is(err, unix.ENXIO) {
			return -1, fmt.Errorf("refusing to use special file at lock file for %s — use Copy config instead", displayPath)
		}
		return -1, fmt.Errorf("could not open lock file for %s: %w", displayPath, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("could not inspect lock file for %s: %w", displayPath, err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("refusing to use special file at lock file for %s — use Copy config instead", displayPath)
	}
	if err := acquireFlockBounded(fd, timeout); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, errConfigLockTimeout) {
			return -1, fmt.Errorf("%s is currently being modified by another process. Please try again", displayPath)
		}
		return -1, fmt.Errorf("could not lock %s: %w", displayPath, err)
	}
	return fd, nil
}

func randomTempName(prefix string) (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func writeTempFileAt(dirFD int, prefix string, content []byte, perm os.FileMode) (string, configFileIdentity, error) {
	if perm == 0 {
		perm = 0o600
	}
	for attempt := 0; attempt < 32; attempt++ {
		name, err := randomTempName(prefix)
		if err != nil {
			return "", configFileIdentity{}, err
		}
		fd, err := unix.Openat(dirFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return "", configFileIdentity{}, err
		}
		f := os.NewFile(uintptr(fd), name)
		cleanup := true
		defer func() {
			if cleanup {
				_ = unix.Unlinkat(dirFD, name, 0)
			}
		}()

		if _, err := f.Write(content); err != nil {
			_ = f.Close()
			return "", configFileIdentity{}, err
		}
		if err := unix.Fchmod(int(f.Fd()), uint32(perm.Perm())); err != nil {
			_ = f.Close()
			return "", configFileIdentity{}, err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return "", configFileIdentity{}, err
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return "", configFileIdentity{}, err
		}
		stagedID := configFileIdentity{
			existed:     true,
			size:        fi.Size(),
			modTimeNano: fi.ModTime().UnixNano(),
			perm:        fi.Mode().Perm(),
			hash:        sha256.Sum256(content),
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			stagedID.dev = uint64(st.Dev)
			stagedID.ino = uint64(st.Ino)
		}
		if err := f.Close(); err != nil {
			return "", configFileIdentity{}, err
		}
		cleanup = false
		return name, stagedID, nil
	}
	return "", configFileIdentity{}, errors.New("could not allocate temporary file")
}

func isRenameSwapUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)
}

func publishVisibleRecoveryFileAt(dirFD int, srcName, baseName, displayPath string) string {
	ts := time.Now().UTC().Format("20060102-150405")
	dirPrefix := strings.TrimSuffix(displayPath, baseName)
	for attempt := 0; attempt < 32; attempt++ {
		var recName string
		if attempt == 0 {
			recName = fmt.Sprintf("%s.cdpproxy-recovered-%s", baseName, ts)
		} else {
			suffix, err := randomTempName("")
			if err != nil {
				break
			}
			recName = fmt.Sprintf("%s.cdpproxy-recovered-%s-%s", baseName, ts, suffix)
		}
		if err := unix.Linkat(dirFD, srcName, dirFD, recName, 0); err == nil {
			_ = unix.Unlinkat(dirFD, srcName, 0)
			return dirPrefix + recName
		} else if !errors.Is(err, unix.EEXIST) {
			break
		}
	}
	return dirPrefix + srcName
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

func lockExistingConfig(dirFD int, name, displayPath string) (*os.File, error) {
	f, err := openRegularFileAt(dirFD, name, displayPath)
	if err != nil {
		return nil, err
	}
	if err := acquireFlockBounded(int(f.Fd()), configFileLockTimeout); err != nil {
		f.Close()
		if errors.Is(err, errConfigLockTimeout) {
			return nil, fmt.Errorf("%s is currently locked by another process. Please try again", displayPath)
		}
		return nil, fmt.Errorf("could not lock %s: %w", displayPath, err)
	}
	return f, nil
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

	// 1. Pin parent directory handle with O_DIRECTORY|O_NOFOLLOW across every component under homeDir.
	pinned, err := openPinnedParentDir(homeDir, absPath, displayPath, opts.createIfMissing)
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
			var st unix.Stat_t
			if err := unix.Fstatat(pinned.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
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

	// 2. Acquire stable per-target advisory lockfile inside the pinned parent directory BEFORE reading.
	lockFD, err := openAndLockFileAt(pinned.fd, lockName, displayPath, configFileLockTimeout)
	if err != nil {
		return false, err
	}
	defer func() {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
	}()

	if opts.writesBlocked() {
		return false, errToolMutationsLockedOut
	}
	var existingBytes []byte
	var origID configFileIdentity
	// Disconnect must also wait for editors locking the file inode directly
	// before consulting either the live config or its backups.
	if !opts.createIfMissing {
		targetFile, err := lockExistingConfig(pinned.fd, baseName, displayPath)
		if errors.Is(err, os.ErrNotExist) {
			_, err = transform(nil, false)
			if errors.Is(err, errConfigNoOp) {
				err = nil
			}
			return false, err
		}
		if err != nil {
			return false, err
		}
		defer targetFile.Close()
		if opts.writesBlocked() {
			return false, errToolMutationsLockedOut
		}
		// Fingerprint the locked descriptor itself. A rename during flock must
		// never cause us to adopt the replacement inode as our original.
		existingBytes, origID, err = readOpenRegularFile(targetFile, displayPath)
		if err != nil {
			return false, err
		}
		var live unix.Stat_t
		if err := unix.Fstatat(pinned.fd, baseName, &live, unix.AT_SYMLINK_NOFOLLOW); err != nil || uint64(live.Dev) != origID.dev || uint64(live.Ino) != origID.ino {
			return false, fmt.Errorf("%s changed while waiting for the file lock. Please retry", displayPath)
		}
	} else {
		existingBytes, origID, err = readRegularFileAt(pinned.fd, baseName, displayPath)
	}
	if err != nil {
		return false, err
	}

	// 4. Parse, transform, and strictly validate the merged output before writing anything.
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

	// 5. Stage & fsync replacement file strictly inside pinned.fd using fchmod + fsync.
	targetTmpName, stagedID, err := writeTempFileAt(pinned.fd, ".cdpproxy-tmp-", updatedBytes, writePerm)
	if err != nil {
		return false, fmt.Errorf("could not stage %s: %w", displayPath, err)
	}
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
		}
	}()

	// 6A. New file creation: verify parent is still live, then linkat(2) so concurrent creation fails with EEXIST
	//     and no unfinished empty file is ever exposed.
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
		if err := unix.Linkat(pinned.fd, targetTmpName, pinned.fd, baseName, 0); err != nil {
			if errors.Is(err, unix.EEXIST) {
				return false, fmt.Errorf("%s was created by another process while saving. Your file was preserved; please click Auto-Connect again", displayPath)
			}
			return false, fmt.Errorf("could not write %s: %w", displayPath, err)
		}
		_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
		removeTmp = false
		_ = unix.Fsync(pinned.fd)
		return opts.committed(false)
	}

	// 6B. Existing file update: verify target unchanged, optionally write backup atomically via pinned.fd,
	//     coordinate with any external flock holder on target, revalidate BOTH pinned parent
	//     AND the live directory entry inode/content AFTER lock wait, then commit with
	//     atomic RENAME_SWAP / RENAME_EXCHANGE + post-swap identity verification!
	if _, curID, err := readRegularFileAt(pinned.fd, baseName, displayPath); err != nil {
		return false, err
	} else if !curID.matches(origID) {
		return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
	}

	backupWritten := false
	shouldBackup := opts.createBackup && (opts.skipBackup == nil || !*opts.skipBackup)
	if shouldBackup {
		if err := ensureNotSymlinkOrSpecialAt(pinned.fd, backupName, backupDisplay); err != nil {
			return false, err
		}
		bakTmpName, _, err := writeTempFileAt(pinned.fd, ".cdpproxy-bak-tmp-", existingBytes, origID.perm)
		if err != nil {
			return false, fmt.Errorf("could not create backup %s: %w", backupDisplay, err)
		}
		if err := ensureNotSymlinkOrSpecialAt(pinned.fd, backupName, backupDisplay); err != nil {
			_ = unix.Unlinkat(pinned.fd, bakTmpName, 0)
			return false, err
		}
		if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
			_ = unix.Unlinkat(pinned.fd, bakTmpName, 0)
			return false, err
		}
		if opts.writesBlocked() {
			_ = unix.Unlinkat(pinned.fd, bakTmpName, 0)
			return false, errToolMutationsLockedOut
		}
		if err := unix.Renameat(pinned.fd, bakTmpName, pinned.fd, backupName); err != nil {
			_ = unix.Unlinkat(pinned.fd, bakTmpName, 0)
			return false, fmt.Errorf("could not create backup %s: %w", backupDisplay, err)
		}
		_ = unix.Fsync(pinned.fd)
		backupWritten = true
	}

	if afterBackupHook != nil {
		afterBackupHook()
	}

	if opts.createIfMissing {
		targetFile, err := lockExistingConfig(pinned.fd, baseName, displayPath)
		if err != nil {
			return false, err
		}
		defer targetFile.Close()
	}

	if opts.writesBlocked() {
		return false, errToolMutationsLockedOut
	}
	// Re-verify BOTH pinned parent AND live directory entry before commit.
	if err := verifyPinnedParentStillLive(homeDir, absPath, displayPath, pinned); err != nil {
		return false, err
	}
	_, liveID, err := readRegularFileAt(pinned.fd, baseName, displayPath)
	if err != nil {
		return false, err
	}
	if !liveID.matches(origID) {
		return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
	}

	if beforeCommitHook != nil {
		beforeCommitHook()
	}

	// P1 #5: Atomically EXCHANGE/SWAP (targetTmpName <-> baseName) instead of destructive renameat!
	// If a non-cooperating editor atomically renamed a newer file over baseName in the window
	// between our final read and commit, the editor's newer file lands intact at targetTmpName
	// instead of being silently unlinked.
	if opts.writesBlocked() {
		return false, errToolMutationsLockedOut
	}
	swapErr := renameSwapAtFn(pinned.fd, targetTmpName, baseName)
	if swapErr == nil {
		_, displacedID, dispErr := readRegularFileAt(pinned.fd, targetTmpName, displayPath)
		if dispErr == nil && displacedID.matches(origID) {
			// Exact match confirmed: the displaced inode was our pre-edit origID.
			_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
			removeTmp = false
			_ = unix.Fsync(pinned.fd)
			return opts.committed(backupWritten)
		}

		// Concurrent edit #1 was displaced into targetTmpName!
		if afterSwapMismatchHook != nil {
			afterSwapMismatchHook()
		}

		// P1.5 / P2.2 / P2.3: Check live baseName inode BEFORE attempting any swap-back so we NEVER
		// displace another concurrent editor save, and accurately handle concurrent deletion (ENOENT).
		_, curTargetID, curErr := readRegularFileAt(pinned.fd, baseName, displayPath)
		if curErr != nil || !curTargetID.matches(stagedID) {
			if curErr == nil && !curTargetID.existed {
				// Target was concurrently removed! Attempt atomic no-replace restore via linkat.
				if linkErr := unix.Linkat(pinned.fd, targetTmpName, pinned.fd, baseName, 0); linkErr == nil {
					_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
					removeTmp = false
					_ = unix.Fsync(pinned.fd)
					return false, fmt.Errorf("%s was removed concurrently while saving; restored the displaced concurrent version to %s — review before retrying", displayPath, displayPath)
				}
				recDisplay := publishVisibleRecoveryFileAt(pinned.fd, targetTmpName, baseName, displayPath)
				removeTmp = false
				_ = unix.Fsync(pinned.fd)
				return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
			}
			// Another concurrent edit (or non-regular file/error) is at baseName.
			recDisplay := publishVisibleRecoveryFileAt(pinned.fd, targetTmpName, baseName, displayPath)
			removeTmp = false
			_ = unix.Fsync(pinned.fd)
			return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
		}

		// baseName still holds our stagedID -> attempt atomic swap-back.
		backErr := renameSwapAtFn(pinned.fd, targetTmpName, baseName)
		if backErr != nil {
			var liveSt unix.Stat_t
			if unix.Fstatat(pinned.fd, baseName, &liveSt, unix.AT_SYMLINK_NOFOLLOW) != nil {
				// Target disappeared right before swap-back -> try atomic no-replace restore via linkat.
				if linkErr := unix.Linkat(pinned.fd, targetTmpName, pinned.fd, baseName, 0); linkErr == nil {
					_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
					removeTmp = false
					_ = unix.Fsync(pinned.fd)
					return false, fmt.Errorf("%s was removed concurrently while saving; restored the displaced concurrent version to %s — review before retrying", displayPath, displayPath)
				}
			}
			recDisplay := publishVisibleRecoveryFileAt(pinned.fd, targetTmpName, baseName, displayPath)
			removeTmp = false
			_ = unix.Fsync(pinned.fd)
			return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
		}

		// Verify what came back out into targetTmpName after swap-back!
		_, postBackID, postErr := readRegularFileAt(pinned.fd, targetTmpName, displayPath)
		if postErr == nil && postBackID.matches(stagedID) {
			// Clean rollback: displaced concurrent edit is back at baseName, our staged file is back at targetTmpName.
			_ = unix.Unlinkat(pinned.fd, targetTmpName, 0)
			removeTmp = false
			_ = unix.Fsync(pinned.fd)
			return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
		}

		// P2.1 / P2.3: Another concurrent edit raced the swap-back itself and landed in targetTmpName!
		// Do NOT perform an unconditional corrective swap and do NOT claim live target still exists;
		// preserve targetTmpName visibly and report only the confirmed recovery location neutrally.
		recDisplay := publishVisibleRecoveryFileAt(pinned.fd, targetTmpName, baseName, displayPath)
		removeTmp = false
		_ = unix.Fsync(pinned.fd)
		return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
	}

	if errors.Is(swapErr, unix.ENOENT) {
		return false, fmt.Errorf("%s was removed by another process while saving. Please retry", displayPath)
	}
	if isRenameSwapUnsupported(swapErr) {
		// P1.6: Fail closed when atomic swap/exchange is unsupported rather than falling back
		// to destructive renameat that could silently overwrite concurrent edits.
		return false, fmt.Errorf("this filesystem does not support safe atomic swap for %s — use Copy config instead", displayPath)
	}
	return false, fmt.Errorf("could not write %s: %w", displayPath, swapErr)
}
