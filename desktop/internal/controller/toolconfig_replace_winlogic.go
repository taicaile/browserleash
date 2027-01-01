package controller

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// rootReplaceFunc abstracts Windows ReplaceFileW(replaced, replacement, backup) over filenames
// relative to a pinned *os.Root so partial-failure recovery (errors 1176 / 1177) can be tested
// deterministically across every OS.
type rootReplaceFunc func(targetName, replacementName, backupName string) error

func fileExistsInRoot(root *os.Root, name string) bool {
	if root == nil || name == "" {
		return false
	}
	_, err := root.Lstat(name)
	return err == nil
}

func readFileHashInRoot(root *os.Root, name string) (int64, [32]byte, bool) {
	f, err := root.Open(name)
	if err != nil {
		return 0, [32]byte{}, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxToolConfigBytes {
		return 0, [32]byte{}, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxToolConfigBytes+1))
	if err != nil || int64(len(data)) > maxToolConfigBytes {
		return 0, [32]byte{}, false
	}
	return fi.Size(), sha256.Sum256(data), true
}

func publishVisibleRecoveryFileInRoot(root *os.Root, srcName, baseName, displayPath string) string {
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
		if err := root.Link(srcName, recName); err == nil {
			_ = root.Remove(srcName)
			return dirPrefix + recName
		} else if !errors.Is(err, os.ErrExist) {
			break
		}
	}
	return dirPrefix + srcName
}

// recoverFailedReplaceInRoot inspects surviving target / replacement / displaced files after a
// failed ReplaceFileW call (including partial failures like ERROR_UNABLE_TO_MOVE_REPLACEMENT 1176
// and ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 1177). It NEVER deletes a displaced file and NEVER leaves
// baseName absent when a displaced copy can be safely restored via atomic no-replace Link.
func recoverFailedReplaceInRoot(
	root *os.Root,
	baseName string,
	displayPath string,
	replacementName string,
	displacedName string,
	stagedHash [32]byte,
	replaceErr error,
) error {
	targetExists := fileExistsInRoot(root, baseName)
	displacedExists := fileExistsInRoot(root, displacedName)

	// Clean up replacementName ONLY if it still contains our own staged bytes.
	if replacementName != "" && replacementName != displacedName && fileExistsInRoot(root, replacementName) {
		if _, h, ok := readFileHashInRoot(root, replacementName); ok && h == stagedHash {
			_ = root.Remove(replacementName)
		}
	}

	if !targetExists && displacedExists {
		// Target went missing during partial ReplaceFileW failure (e.g. error 1176/1177):
		// attempt atomic no-replace restore via Link so we never overwrite a concurrent creator.
		if linkErr := root.Link(displacedName, baseName); linkErr == nil {
			_ = root.Remove(displacedName)
			return fmt.Errorf("could not safely replace %s (original file restored intact) — use Copy config instead: %w", displayPath, replaceErr)
		}
		// Another process created baseName concurrently or Link failed: keep baseName intact
		// and preserve displacedName at a clear visible recovery path!
		recDisplay := publishVisibleRecoveryFileInRoot(root, displacedName, baseName, displayPath)
		return fmt.Errorf("could not safely replace %s; preserved displaced file at %s — inspect %s and %s before retrying: %w", displayPath, recDisplay, displayPath, recDisplay, replaceErr)
	}

	if displacedExists {
		// Never delete a surviving displaced file; surface it at a visible recovery path.
		recDisplay := publishVisibleRecoveryFileInRoot(root, displacedName, baseName, displayPath)
		return fmt.Errorf("could not safely replace %s; preserved displaced file at %s — inspect %s and %s before retrying: %w", displayPath, recDisplay, displayPath, recDisplay, replaceErr)
	}

	return fmt.Errorf("could not safely replace %s — use Copy config instead: %w", displayPath, replaceErr)
}

// commitExistingWithReplaceFile executes backup-preserving replacement on a pinned *os.Root using
// ReplaceFileW semantics, verifying the displaced file hash and recovering safely on partial failures
// (including 1176/1177) or concurrent edits without ever losing user data.
func commitExistingWithReplaceFile(
	root *os.Root,
	baseName string,
	displayPath string,
	targetTmpName string,
	origSize int64,
	origHash [32]byte,
	stagedHash [32]byte,
	replaceFn rootReplaceFunc,
	afterSwapMismatchHook func(),
) (bool, error) {
	displacedName, err := randomTempName(".cdpproxy-displaced-")
	if err != nil {
		return false, fmt.Errorf("could not prepare safe replace for %s: %w", displayPath, err)
	}

	if err := replaceFn(baseName, targetTmpName, displacedName); err != nil {
		return false, recoverFailedReplaceInRoot(root, baseName, displayPath, targetTmpName, displacedName, stagedHash, err)
	}

	dispSize, dispHash, dispOK := readFileHashInRoot(root, displacedName)
	if dispOK && dispSize == origSize && dispHash == origHash {
		_ = root.Remove(displacedName)
		return true, nil
	}

	// Concurrent edit #1 was displaced into displacedName!
	if afterSwapMismatchHook != nil {
		afterSwapMismatchHook()
	}

	// Check live baseName BEFORE attempting rollback so we never displace a newer 2nd edit.
	_, curHash, curOK := readFileHashInRoot(root, baseName)
	if !curOK || curHash != stagedHash {
		recDisplay := publishVisibleRecoveryFileInRoot(root, displacedName, baseName, displayPath)
		return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
	}

	// Target still holds our staged content -> attempt backup-preserving rollback via ReplaceFileW.
	restoreTmpName, tmpErr := randomTempName(".cdpproxy-restore-")
	if tmpErr != nil {
		recDisplay := publishVisibleRecoveryFileInRoot(root, displacedName, baseName, displayPath)
		return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
	}

	if rErr := replaceFn(baseName, displacedName, restoreTmpName); rErr != nil {
		// Handle partial failure on rollback itself (e.g. 1176/1177) without losing displacedName or restoreTmpName!
		targetExists := fileExistsInRoot(root, baseName)
		displacedExists := fileExistsInRoot(root, displacedName)
		restoreExists := fileExistsInRoot(root, restoreTmpName)

		var preserved []string
		if !targetExists && displacedExists {
			if linkErr := root.Link(displacedName, baseName); linkErr == nil {
				_ = root.Remove(displacedName)
				displacedExists = false
				targetExists = true
			}
		}
		if displacedExists {
			preserved = append(preserved, publishVisibleRecoveryFileInRoot(root, displacedName, baseName, displayPath))
		}
		if restoreExists {
			if _, h, ok := readFileHashInRoot(root, restoreTmpName); ok && h == stagedHash {
				_ = root.Remove(restoreTmpName)
			} else {
				preserved = append(preserved, publishVisibleRecoveryFileInRoot(root, restoreTmpName, baseName, displayPath))
			}
		}
		if len(preserved) > 0 {
			return false, fmt.Errorf("%s was modified concurrently while saving; preserved surviving copy at %s (target present=%t) — review before retrying: %w", displayPath, strings.Join(preserved, ", "), targetExists, rErr)
		}
		return false, fmt.Errorf("%s was modified concurrently while saving; target preserved (present=%t) — review before retrying: %w", displayPath, targetExists, rErr)
	}

	_, restoredOutHash, outOK := readFileHashInRoot(root, restoreTmpName)
	if outOK && restoredOutHash == stagedHash {
		_ = root.Remove(restoreTmpName)
		return false, fmt.Errorf("%s was modified by another process while saving. Your newer changes were preserved; please click Auto-Connect again", displayPath)
	}

	// Another concurrent edit raced the rollback itself and landed in restoreTmpName:
	// do NOT perform an unconditional corrective swap and do NOT claim live target still exists;
	// preserve restoreTmpName visibly and report only the confirmed recovery location neutrally.
	recDisplay := publishVisibleRecoveryFileInRoot(root, restoreTmpName, baseName, displayPath)
	return false, fmt.Errorf("concurrent modification detected for %s; preserved the displaced file at %s — inspect %s and %s before retrying", displayPath, recDisplay, displayPath, recDisplay)
}
