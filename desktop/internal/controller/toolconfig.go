package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/taicaile/browserleash/registry"
)

// ToolConfigState represents the inspected on-disk configuration status for an AI tool.
type ToolConfigState string

const (
	ToolStateConfigured    ToolConfigState = "configured"
	ToolStateNeedsUpdate   ToolConfigState = "needs_update"
	ToolStateNotConfigured ToolConfigState = "not_configured"
	ToolStateInvalidConfig ToolConfigState = "invalid_config"
	ToolStateManualOnly    ToolConfigState = "manual_only"
)

const maxToolConfigBytes = 16 * 1024 * 1024 // 16 MiB safety cap

var (
	errParentDirMissing = errors.New("parent directory does not exist")

	configPathLockMu sync.Mutex
	configPathLocks  = make(map[string]*sync.Mutex)
)

func lockConfigPath(absPath string) func() {
	clean := filepath.Clean(absPath)
	configPathLockMu.Lock()
	mu, ok := configPathLocks[clean]
	if !ok {
		mu = &sync.Mutex{}
		configPathLocks[clean] = mu
	}
	configPathLockMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

// Different tools share one bounded restore state file. Hold both locks
// through publication, checking for a native timeout after each wait.
func (c *Controller) lockToolConfig(path string) (func(), error) {
	unlock := lockConfigPath(path)
	if c.ToolMutationsLocked() {
		unlock()
		return nil, errToolMutationsLockedOut
	}
	unlockState := lockConfigPath(toolRestoreStatePath(c.opts.StateDir))
	release := func() {
		unlockState()
		unlock()
	}
	if c.ToolMutationsLocked() {
		release()
		return nil, errToolMutationsLockedOut
	}
	return release, nil
}

// ToolStatus reports read-only detection results for one supported AI tool.
type ToolStatus struct {
	Tool                  string          `json:"tool"`
	Label                 string          `json:"label"`
	State                 ToolConfigState `json:"state"`
	ManagedByBrowserLeash bool            `json:"managed_by_browserleash"`
	Installed             bool            `json:"installed"`
	InstallSource         string          `json:"install_source,omitempty"`
	IconPNG               string          `json:"icon_png,omitempty"` // Local, base64-encoded PNG. Never expose the bundle path.
	AutoConnectSupported  bool            `json:"auto_connect_supported"`
	ConfigPath            string          `json:"config_path"`
	DetectedURL           string          `json:"detected_url,omitempty"`
	Detail                string          `json:"detail,omitempty"`
	RestartHint           string          `json:"restart_hint,omitempty"`
}

// ToolStatusesSnapshot aggregates per-tool config status and live connected client count.
type ToolStatusesSnapshot struct {
	ListenAddr      string       `json:"listen_addr"`
	ProxyURL        string       `json:"proxy_url"`
	RequireToken    bool         `json:"require_token"`
	ActiveClients   int          `json:"active_clients"`
	ConfiguredCount int          `json:"configured_count"`
	ManagedCount    int          `json:"managed_count,omitempty"`
	DetectedCount   int          `json:"detected_count"`
	Tools           []ToolStatus `json:"tools"`
}

// AutoConnectResult reports the outcome of a 1-click Auto-Connect config write.
type AutoConnectResult struct {
	Tool          string               `json:"tool"`
	Label         string               `json:"label"`
	ConfigPath    string               `json:"config_path"`
	BackupCreated bool                 `json:"backup_created"`
	BackupPath    string               `json:"backup_path,omitempty"`
	Message       string               `json:"message"`
	Statuses      ToolStatusesSnapshot `json:"statuses"`
}

type toolTargetSpec struct {
	tool                 string
	label                string
	format               string // "json" | "toml" | "manual"
	autoConnectSupported bool
	absPath              string
	displayPath          string
	restartHint          string
}

func (c *Controller) resolvedHomeDir() (string, error) {
	if h := strings.TrimSpace(c.opts.HomeDir); h != "" {
		return h, nil
	}
	return os.UserHomeDir()
}

func resolveToolTarget(tool, homeDir string) toolTargetSpec {
	t := registry.Lookup(strings.ToLower(strings.TrimSpace(tool)))
	if !t.AutoFile() {
		return toolTargetSpec{tool: "other", label: "Other", format: "manual",
			displayPath: "Your MCP client config", restartHint: "Restart your AI app to activate."}
	}
	rel := t.Config.Path
	root, prefix := homeDir, "~/"
	switch runtime.GOOS {
	case "darwin":
		if t.Config.Darwin != "" {
			rel = t.Config.Darwin
		}
	case "windows":
		if t.Config.Windows != "" {
			rel = "AppData/Roaming/" + t.Config.Windows
			if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" && !strings.HasPrefix(homeDir, os.TempDir()) {
				root, prefix, rel = appData, `%APPDATA%\`, filepath.FromSlash(t.Config.Windows)
			}
		}
	}
	return toolTargetSpec{tool: t.ID, label: t.Label, format: t.Config.Format, autoConnectSupported: true,
		absPath: filepath.Join(root, filepath.FromSlash(rel)), displayPath: prefix + rel, restartHint: t.Config.Restart}
}

// GetToolStatuses performs read-only inspection of supported AI tool configs against
// the active BrowserLeash loopback proxy address.
func (c *Controller) GetToolStatuses() ToolStatusesSnapshot {
	addr, requireToken := c.currentPinnedListenAddr()
	validatedAddr := DefaultListenAddr
	if v, err := ValidateLoopbackAddr(addr); err == nil {
		validatedAddr = v
	}
	proxyURL := "http://" + validatedAddr
	if requireToken {
		proxyURL += "/t/<YOUR_TOKEN>"
	}

	activeClients := c.currentActiveClients()
	homeDir, homeErr := c.resolvedHomeDir()

	tools := make([]ToolStatus, 0, len(registry.Tools)+1)
	configuredCount := 0
	managedCount := 0
	detectedCount := 0

	var restoreState *toolRestoreStateFile
	if strings.TrimSpace(c.opts.StateDir) != "" {
		restoreStateMu.Lock()
		if loaded, err := loadToolRestoreState(c.opts.StateDir); err == nil {
			restoreState = loaded
		}
		restoreStateMu.Unlock()
	}

	lookPath := c.opts.LookPathFn
	if lookPath == nil {
		lookPath = safeLookPathForHome(homeDir, runtime.GOOS)
	}
	allowSystemAppProbe := strings.TrimSpace(c.opts.HomeDir) == ""

	for _, t := range registry.Tools {
		id := t.ID
		source, appPath := detectToolInstallation(t, homeDir, lookPath, runtime.GOOS, allowSystemAppProbe)
		installed := source != ""
		st := ToolStatus{Tool: id, Label: t.Name, State: ToolStateManualOnly}
		if t.AutoFile() {
			spec := resolveToolTarget(id, homeDir)
			if homeErr != nil || homeDir == "" {
				st.State = ToolStateNotConfigured
				st.ConfigPath, st.RestartHint = spec.displayPath, spec.restartHint
				st.Detail = "Could not locate your home directory. Use Copy config instead."
			} else {
				var meta *toolRestoreEntry
				if restoreState != nil {
					meta = restoreState.Tools[id]
				}
				st = inspectToolTarget(homeDir, spec, validatedAddr, meta)
				if !installed && regularFileExistsInSafeParent(homeDir, spec.absPath, spec.displayPath) {
					installed, source = true, "config_file"
				}
			}
		}
		if st.State == ToolStateConfigured || st.State == ToolStateNeedsUpdate || st.State == ToolStateInvalidConfig {
			installed = true
			if source == "" {
				source = "config_file"
			}
		}
		st.Installed = installed
		st.InstallSource = source
		if appPath != "" && c.opts.ToolIconFn != nil {
			st.IconPNG = c.opts.ToolIconFn(id, appPath)
		}
		if st.State == ToolStateConfigured {
			configuredCount++
		}
		if st.ManagedByBrowserLeash {
			managedCount++
		}
		if st.Installed {
			detectedCount++
		}
		tools = append(tools, st)
	}

	tools = append(tools, ToolStatus{Tool: "other", Label: "Other", State: ToolStateManualOnly,
		ConfigPath: "Your MCP client config", Detail: "Copy the MCP config snippet for any other tool.",
		RestartHint: "Restart your AI app to activate."})

	return ToolStatusesSnapshot{
		ListenAddr:      validatedAddr,
		ProxyURL:        proxyURL,
		RequireToken:    requireToken,
		ActiveClients:   activeClients,
		ConfiguredCount: configuredCount,
		ManagedCount:    managedCount,
		DetectedCount:   detectedCount,
		Tools:           tools,
	}
}

// isTCCProtectedPath reports whether target falls inside a macOS TCC-protected user folder
// (Documents, Desktop, Downloads, Pictures, Movies, Music, iCloud Mobile Documents) using
// case-insensitive comparison against both raw and canonical home paths so macOS case-aliases
// (e.g. ~/documents or ~/DESKTOP) and /var -> /private/var aliases never slip through.
func isTCCProtectedPath(homeDir, target, goos string) bool {
	if goos != "darwin" || strings.TrimSpace(homeDir) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	cleanTarget := strings.ToLower(filepath.Clean(target))
	sep := string(filepath.Separator)

	homes := []string{filepath.Clean(homeDir)}
	if realHome, err := filepath.EvalSymlinks(homes[0]); err == nil && realHome != "" && realHome != homes[0] {
		homes = append(homes, filepath.Clean(realHome))
	}

	subfolders := [][]string{
		{"documents"},
		{"desktop"},
		{"downloads"},
		{"pictures"},
		{"movies"},
		{"music"},
		{"library", "mobile documents"},
	}
	for _, h := range homes {
		lowerH := strings.ToLower(h)
		for _, sub := range subfolders {
			dir := filepath.Join(append([]string{lowerH}, sub...)...)
			if cleanTarget == dir || strings.HasPrefix(cleanTarget, dir+sep) {
				return true
			}
		}
	}
	return false
}

// resolveSafePathNoTCC walks every intermediate path component and multi-hop symlink (up to 40 hops)
// using os.Lstat + os.Readlink, aborting immediately if ANY component or symlink target enters a
// macOS TCC-protected directory. Returns (resolvedPath, info, true) only when the path exists and
// every traversed hop stayed outside TCC-protected directories.
func resolveSafePathNoTCC(homeDir, target, goos string) (string, os.FileInfo, bool) {
	if strings.TrimSpace(target) == "" {
		return "", nil, false
	}
	curPath := filepath.Clean(target)
	if !filepath.IsAbs(curPath) {
		return "", nil, false
	}
	if isTCCProtectedPath(homeDir, curPath, goos) {
		return "", nil, false
	}

	const maxHops = 40
	hops := 0

	for {
		vol := filepath.VolumeName(curPath)
		rest := strings.TrimPrefix(curPath, vol)
		sep := string(filepath.Separator)
		parts := strings.Split(strings.TrimLeft(rest, sep), sep)

		prefix := vol + sep
		if vol == "" {
			prefix = sep
		}

		restarted := false
		var lastInfo os.FileInfo
		for i, part := range parts {
			if part == "" || part == "." {
				continue
			}
			next := filepath.Join(prefix, part)
			if isTCCProtectedPath(homeDir, next, goos) {
				return "", nil, false
			}
			info, err := os.Lstat(next)
			if err != nil {
				return "", nil, false
			}
			if info.Mode()&os.ModeSymlink != 0 {
				hops++
				if hops > maxHops {
					return "", nil, false
				}
				linkTarget, linkErr := os.Readlink(next)
				if linkErr != nil {
					return "", nil, false
				}
				if !filepath.IsAbs(linkTarget) {
					linkTarget = filepath.Join(prefix, linkTarget)
				}
				linkTarget = filepath.Clean(linkTarget)
				if isTCCProtectedPath(homeDir, linkTarget, goos) {
					return "", nil, false
				}
				// Reconstruct remaining unvisited path components after this symlink.
				if i+1 < len(parts) {
					rem := append([]string{linkTarget}, parts[i+1:]...)
					curPath = filepath.Clean(filepath.Join(rem...))
				} else {
					curPath = linkTarget
				}
				if isTCCProtectedPath(homeDir, curPath, goos) {
					return "", nil, false
				}
				restarted = true
				break
			}
			prefix = next
			lastInfo = info
		}
		if !restarted {
			if lastInfo == nil {
				return "", nil, false
			}
			return prefix, lastInfo, true
		}
	}
}

// safeLookPathForHome searches PATH entries for an executable binary while skipping empty,
// relative, and macOS TCC-protected directories (including intermediate & multi-hop symlinks
// and case-insensitive aliases on darwin).
func safeLookPathForHome(homeDir, goos string) func(string) (string, error) {
	return func(name string) (string, error) {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || strings.ContainsAny(trimmed, `/\`) {
			return "", os.ErrNotExist
		}
		pathEnv := os.Getenv("PATH")
		if pathEnv == "" {
			return "", os.ErrNotExist
		}
		exts := []string{""}
		if goos == "windows" {
			rawExt := os.Getenv("PATHEXT")
			if rawExt == "" {
				rawExt = ".COM;.EXE;.BAT;.CMD"
			}
			exts = exts[:0]
			for _, e := range strings.Split(rawExt, ";") {
				e = strings.TrimSpace(e)
				if e != "" {
					exts = append(exts, strings.ToLower(e))
				}
			}
			if len(exts) == 0 {
				exts = []string{".exe", ".cmd", ".bat", ".com"}
			}
		}

		for _, dir := range filepath.SplitList(pathEnv) {
			dir = strings.TrimSpace(dir)
			if dir == "" || !filepath.IsAbs(dir) {
				continue
			}
			resolvedDir, dirInfo, ok := resolveSafePathNoTCC(homeDir, dir, goos)
			if !ok || !dirInfo.IsDir() {
				continue
			}

			for _, ext := range exts {
				cand := filepath.Join(resolvedDir, trimmed+ext)
				_, info, candOK := resolveSafePathNoTCC(homeDir, cand, goos)
				if !candOK || info.IsDir() {
					continue
				}
				if goos == "windows" || info.Mode()&0o111 != 0 {
					return filepath.Join(filepath.Clean(dir), trimmed+ext), nil
				}
			}
		}
		return "", os.ErrNotExist
	}
}

// detectToolInstallation performs strictly read-only, prompt-free OS detection for a
// supported AI tool via TCC-safe PATH lookup and standard user config/app directories.
// It NEVER modifies files, NEVER accesses TCC-protected user folders, and NEVER spawns processes.
func detectToolInstallation(t registry.Tool, homeDir string, lookPath func(string) (string, error), goos string, allowSystemAppProbe bool) (source, appPath string) {
	// PATH or a config directory can win detection even for a desktop app.
	// Resolve its icon independently, using only reviewed catalog locations.
	if goos == "darwin" {
		appPath = darwinAppPath(t, homeDir, allowSystemAppProbe)
	}
	for _, name := range t.Detect.Bin {
		if lookPath != nil {
			if p, err := lookPath(name); err == nil && strings.TrimSpace(p) != "" {
				return "path", appPath
			}
		}
	}
	if homeDir != "" {
		for _, rel := range t.Detect.Home {
			if matchesToolPath(homeDir, filepath.Join(homeDir, rel), goos) {
				return "config_dir", appPath
			}
		}
	}
	var roots, paths []string
	switch goos {
	case "darwin":
		if appPath != "" {
			return "app_bundle", appPath
		}
	case "windows":
		if allowSystemAppProbe {
			paths, roots = t.Detect.Windows, []string{os.Getenv("LOCALAPPDATA")}
		}
	case "linux":
		paths, roots = t.Detect.Linux, []string{homeDir}
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		for _, rel := range paths {
			if matchesToolPath(homeDir, filepath.Join(root, rel), goos) {
				return "app_bundle", ""
			}
		}
	}
	return "", ""
}

func darwinAppPath(t registry.Tool, homeDir string, allowSystemAppProbe bool) string {
	var roots []string
	if allowSystemAppProbe {
		roots = append(roots, "/Applications")
	}
	if homeDir != "" {
		roots = append(roots, filepath.Join(homeDir, "Applications"))
	}
	for _, root := range roots {
		for _, name := range t.Detect.Darwin {
			path, info, ok := resolveSafePathNoTCC(homeDir, filepath.Join(root, name), "darwin")
			if ok && info.IsDir() && strings.EqualFold(filepath.Ext(path), ".app") {
				return path
			}
		}
	}
	return ""
}

// A trailing star matches versioned extension directories. Resolve the parent
// before listing it, and never follow a match into a protected location.
func matchesToolPath(homeDir, path, goos string) bool {
	if !strings.HasSuffix(path, "*") {
		_, _, ok := resolveSafePathNoTCC(homeDir, path, goos)
		return ok
	}
	dir, info, ok := resolveSafePathNoTCC(homeDir, filepath.Dir(path), goos)
	if !ok || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	prefix := strings.TrimSuffix(filepath.Base(path), "*")
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			return true
		}
	}
	return false
}

func (c *Controller) currentActiveClients() int {
	c.mu.Lock()
	prx := c.prx
	mode := c.mode
	extClients := c.extStatus.ActiveClients
	c.mu.Unlock()

	if prx != nil {
		return prx.Status().ActiveClients
	}
	if mode == ModeExternalCLI {
		return extClients
	}
	return 0
}

// AutoConnectTool safely updates the canonical MCP config file for an auto_file tool
// using a .browserleash.bak backup, per-target serialization, identity CAS, and atomic rename.
// Calling AutoConnectTool when a tool is already connected to the active BrowserLeash address
// is an idempotent no-op that preserves the pre-BrowserLeash backup and restore metadata.
func (c *Controller) AutoConnectTool(tool string) (AutoConnectResult, error) {
	return c.autoConnectToolWithHooks(tool, nil, nil)
}

func (c *Controller) autoConnectToolWithHook(tool string, afterBackupHook func()) (AutoConnectResult, error) {
	return c.autoConnectToolWithHooks(tool, afterBackupHook, nil)
}

func (c *Controller) autoConnectToolWithHooks(tool string, afterBackupHook, beforeCommitHook func()) (AutoConnectResult, error) {
	return c.autoConnectToolWithAllHooks(tool, afterBackupHook, beforeCommitHook, nil)
}

func (c *Controller) autoConnectToolWithAllHooks(tool string, afterBackupHook, beforeCommitHook, afterSwapMismatchHook func()) (AutoConnectResult, error) {
	c.toolOpsMu.RLock()
	defer c.toolOpsMu.RUnlock()
	if c.toolMutationsLocked.Load() {
		return AutoConnectResult{Statuses: c.GetToolStatuses()}, errToolMutationsLockedOut
	}

	normTool := strings.ToLower(strings.TrimSpace(tool))
	if !registry.Lookup(normTool).AutoFile() {
		return AutoConnectResult{Statuses: c.GetToolStatuses()}, errors.New("Auto-Connect is unavailable for this tool. Use manual setup.")
	}

	addr, requireToken := c.currentPinnedListenAddr()
	if requireToken {
		return AutoConnectResult{Statuses: c.GetToolStatuses()}, errors.New("This external CLI proxy requires a client token. Use Copy config and insert your token manually.")
	}
	validatedAddr := DefaultListenAddr
	if v, err := ValidateLoopbackAddr(addr); err == nil {
		validatedAddr = v
	}
	browserURL := "http://" + validatedAddr

	homeDir, err := c.resolvedHomeDir()
	if err != nil || strings.TrimSpace(homeDir) == "" {
		return AutoConnectResult{Statuses: c.GetToolStatuses()}, errors.New("Could not determine your home directory. Use Copy config instead.")
	}

	spec := resolveToolTarget(normTool, homeDir)
	unlock, err := c.lockToolConfig(spec.absPath)
	if err != nil {
		return AutoConnectResult{}, err
	}
	defer unlock()

	// Re-resolve inside lock so concurrent Claude target creation is consistent.
	spec = resolveToolTarget(normTool, homeDir)

	// Fail closed BEFORE mutating user config if BrowserLeash's restore metadata directory is unwritable.
	if err := preflightToolRestoreStateWritable(c.opts.StateDir); err != nil {
		return AutoConnectResult{
			Tool:       spec.tool,
			Label:      spec.label,
			ConfigPath: spec.displayPath,
			Statuses:   c.GetToolStatuses(),
		}, err
	}

	var (
		capturedRestore *toolRestoreEntry
		alreadyConn     bool
		skipBackup      bool
	)

	backupDisplay := spec.displayPath + ".browserleash.bak"
	backupCreated, err := transactionalModifyConfigFile(
		homeDir,
		spec.absPath,
		spec.displayPath,
		backupDisplay,
		transactionalSaveOptions{
			fenced:          c.ToolMutationsLocked,
			createIfMissing: true,
			createBackup:    true,
			skipBackup:      &skipBackup,
			afterCommit: func(backupCreated bool) error {
				if capturedRestore == nil {
					return nil
				}
				if backupCreated {
					if cands := readCandidateBackupsSafe(homeDir, spec.absPath, spec.displayPath); len(cands) > 0 && cands[0].suffix == ".browserleash.bak" {
						capturedRestore.BackupModTimeNano = cands[0].modTimeNano
						capturedRestore.BackupSHA256 = cands[0].hashHex
						if cands[0].modTimeNano > capturedRestore.UpdatedAtUnixNano {
							capturedRestore.UpdatedAtUnixNano = cands[0].modTimeNano
						}
					}
				}

				return c.recordToolRestoreEntry(capturedRestore)
			},
		},
		func(existingBytes []byte, existed bool) ([]byte, error) {
			// Read ownership under the same lock as the live configuration.
			existingMeta, metaErr := c.lookupToolRestoreEntryStrict(homeDir, spec)
			if metaErr != nil {
				return nil, fmt.Errorf("BrowserLeash restore state is unreadable: %w", metaErr)
			}

			// Idempotent connect: if this tool already points to BrowserLeash's active address,
			// do not rewrite disk or clobber the pre-BrowserLeash backup / restore snapshot.
			if existed && len(strings.TrimSpace(string(existingBytes))) > 0 {
				var curSt ToolStatus
				switch spec.format {
				case "json":
					curSt = inspectJSONToolConfig(ToolStatus{ConfigPath: spec.displayPath}, existingBytes, validatedAddr)
				case "toml":
					curSt = inspectTOMLToolConfig(ToolStatus{ConfigPath: spec.displayPath}, string(existingBytes), validatedAddr)
				}
				if curSt.State == ToolStateConfigured {
					alreadyConn = true
					return nil, errConfigNoOp
				}
			}

			// Carry the original snapshot across updates, even if the new
			// listen address coincides with the original user endpoint.
			curMatch, hasCurMatch := inspectSingleChromeDevToolsMatch(spec.format, existingBytes)
			if existed && hasCurMatch && existingMeta.isActive() {
				priorManagedAddrs := existingMeta.allManagedAddrs()
				_, pointsToOldManaged := matchEntryAgainstManagedAddrs(curMatch.command, curMatch.args, "", priorManagedAddrs)
				managedKeyMatches := existingMeta.ManagedKey == curMatch.key
				if pointsToOldManaged && managedKeyMatches {
					skipBackup = true
					preserved := existingMeta.clone()
					preserved.ManagedKey = curMatch.key
					preserved.ManagedAddr = validatedAddr
					preserved.ManagedAddrs = collectUniqueAddrs(validatedAddr, priorManagedAddrs)
					preserved.UpdatedAtUnixNano = nowUnixNano()
					capturedRestore = preserved
				}
			}

			// Before restore metadata existed, an exact generated invocation
			// and a matching backup are the only evidence of a port update.
			if capturedRestore == nil && hasCurMatch && existingMeta == nil {
				if baseline, old := legacyToolBaseline(homeDir, spec, curMatch); baseline != nil {
					skipBackup = true
					baseline.ManagedKey = curMatch.key
					baseline.ManagedAddr = validatedAddr
					baseline.ManagedAddrs = collectUniqueAddrs(validatedAddr, []string{old})
					baseline.UpdatedAtUnixNano = nowUnixNano()
					capturedRestore = baseline
				}
			}

			if capturedRestore == nil {
				blockedAddrs := []string{validatedAddr}
				if entry, ok := extractRestoreEntryFromBytes(spec, existingBytes, existed, blockedAddrs); ok {
					managedKey := "chrome-devtools"
					if spec.format == "toml" {
						managedKey = "chrome_devtools"
					}
					if hasCurMatch {
						managedKey = curMatch.key
					}

					entry.ManagedKey = managedKey
					entry.ManagedAddr = validatedAddr
					entry.ManagedAddrs = []string{validatedAddr}
					entry.UpdatedAtUnixNano = nowUnixNano()
					capturedRestore = entry
				}
			}

			if capturedRestore != nil {
				if err := c.checkRestoreSize(capturedRestore); err != nil {
					return nil, err
				}
			}
			if skipBackup {
				return repointManagedTool(existingBytes, spec, curMatch, validatedAddr)
			}
			switch spec.format {
			case "json":
				return upsertJSONMCPConfig(existingBytes, browserURL, validatedAddr, spec.displayPath)
			case "toml":
				out, tomlErr := upsertCodexTOML(string(existingBytes), browserURL, validatedAddr, spec.displayPath)
				if tomlErr != nil {
					return nil, tomlErr
				}
				return []byte(out), nil
			default:
				return nil, errors.New("unsupported tool config format")
			}
		},
		afterBackupHook,
		beforeCommitHook,
		afterSwapMismatchHook,
	)
	if err != nil {
		return AutoConnectResult{
			Tool:       spec.tool,
			Label:      spec.label,
			ConfigPath: spec.displayPath,
			Statuses:   c.GetToolStatuses(),
		}, err
	}

	if alreadyConn {
		return AutoConnectResult{
			Tool:          spec.tool,
			Label:         spec.label,
			ConfigPath:    spec.displayPath,
			BackupCreated: false,
			Message:       fmt.Sprintf("%s is already connected in %s.", spec.label, spec.displayPath),
			Statuses:      c.GetToolStatuses(),
		}, nil
	}

	if !backupCreated {
		backupDisplay = ""
	}

	var msg string
	if backupCreated {
		msg = fmt.Sprintf("Saved to %s (backup created). %s", spec.displayPath, spec.restartHint)
	} else {
		msg = fmt.Sprintf("Saved to %s. %s", spec.displayPath, spec.restartHint)
	}

	return AutoConnectResult{
		Tool:          spec.tool,
		Label:         spec.label,
		ConfigPath:    spec.displayPath,
		BackupCreated: backupCreated,
		BackupPath:    backupDisplay,
		Message:       msg,
		Statuses:      c.GetToolStatuses(),
	}, nil
}

// A port migration owns only the browser URL. Patch that single argv token
// without rebuilding the command, comments, other arguments or sibling fields.
func repointManagedTool(src []byte, spec toolTargetSpec, m matchedMCPServer, addr string) ([]byte, error) {
	invalid := fmt.Errorf("could not safely update the browser URL in %s", spec.displayPath)
	child := parseChromeDevToolsInvocation(m.command, m.args).childArgs
	index := -1
	value := "http://" + addr
	for i, arg := range child {
		flag, _, joined := strings.Cut(strings.TrimSpace(arg), "=")
		if !strings.EqualFold(flag, "--browserUrl") && !strings.EqualFold(flag, "--browser-url") {
			continue
		}
		index = len(m.args) - len(child) + i
		if joined {
			value = flag + "=" + value
		} else {
			index++
		}
		break
	}
	if index < 0 || index >= len(m.args) {
		return nil, invalid
	}

	// Find the element by index, since another argument or comment can
	// contain exactly the same URL.
	var start, end int
	if spec.format == "json" {
		_, _, args, _, offset, ok := extractJSONEntryRawSpans(src, m.key)
		if !ok || len(args) == 0 {
			return nil, invalid
		}
		pos := 1
		for i := 0; i <= index; i++ {
			start = skipJSONWS(args, pos)
			next, err := scanJSONStringRaw(args, start)
			if err != nil {
				return nil, invalid
			}
			end = next
			pos = skipJSONWS(args, end) + 1
		}
		start += offset
		end += offset
	} else {
		_, args, offset := extractTOMLRawCommandAndArgs(string(src), m.key)
		if len(args) == 0 {
			return nil, invalid
		}
		p := tomlParser{src: args, pos: 1, line: 1}
		for i := 0; i <= index; i++ {
			p.skipWSAndComments()
			start = p.pos
			if _, err := p.parseValue(p.line); err != nil {
				return nil, invalid
			}
			end = p.pos
			p.skipWSAndComments()
			p.pos++
		}
		start += offset
		end += offset
	}
	// The new URL contains only a validated loopback address and port.
	quote := src[start]
	replacement := append([]byte{quote}, value...)
	replacement = append(replacement, quote)
	out := applyBytesReplacements(src, []bytesReplacement{{start: start, end: end, data: replacement}})
	updated, ok := inspectSingleChromeDevToolsMatch(spec.format, out)
	want := slices.Clone(m.args)
	want[index] = value
	if !ok || updated.key != m.key || updated.command != m.command || !slices.Equal(updated.args, want) ||
		evaluateMCPArgsStatus(ToolStatus{}, updated.command, updated.args, addr).State != ToolStateConfigured {
		return nil, invalid
	}
	return out, nil
}

func inspectSingleChromeDevToolsMatch(format string, raw []byte) (matchedMCPServer, bool) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return matchedMCPServer{}, false
	}
	var servers map[string]any
	switch format {
	case "json":
		root, err := parseStrictJSONObject(raw)
		if err != nil {
			return matchedMCPServer{}, false
		}
		m, ok := root["mcpServers"].(map[string]any)
		if !ok {
			return matchedMCPServer{}, false
		}
		servers = m
	case "toml":
		parsed, err := validateTOMLConforming(string(raw))
		if err != nil {
			return matchedMCPServer{}, false
		}
		m, ok := parsed["mcp_servers"].(map[string]any)
		if !ok {
			return matchedMCPServer{}, false
		}
		servers = m
	default:
		return matchedMCPServer{}, false
	}
	matchRes := inspectMCPServersMap(servers)
	if matchRes.invalid != "" || len(matchRes.matches) != 1 {
		return matchedMCPServer{}, false
	}
	return matchRes.matches[0], true
}

func inspectToolTarget(homeDir string, spec toolTargetSpec, expectedAddr string, meta *toolRestoreEntry) ToolStatus {
	base := ToolStatus{
		Tool:                 spec.tool,
		Label:                spec.label,
		State:                ToolStateNotConfigured,
		AutoConnectSupported: spec.autoConnectSupported,
		ConfigPath:           spec.displayPath,
		RestartHint:          spec.restartHint,
	}

	raw, id, err := readRegularConfigFileSafe(homeDir, spec.absPath, spec.displayPath)
	if err != nil {
		base.State = ToolStateInvalidConfig
		base.Detail = err.Error()
		return base
	}
	if !id.existed || len(strings.TrimSpace(string(raw))) == 0 {
		base.Detail = fmt.Sprintf("Not configured yet (%s).", spec.displayPath)
		return base
	}

	switch spec.format {
	case "json":
		base = inspectJSONToolConfig(base, raw, expectedAddr)
	case "toml":
		base = inspectTOMLToolConfig(base, string(raw), expectedAddr)
	default:
		base.State = ToolStateManualOnly
	}
	if meta != nil && filepath.Clean(meta.ConfigPath) != filepath.Clean(spec.absPath) {
		meta = nil
	}
	if meta == nil {
		// A matching listener is not proof of ownership. Only a verified
		// legacy baseline can stand in for missing restore metadata.
		if base.State == ToolStateConfigured || base.State == ToolStateNeedsUpdate {
			if m, ok := inspectSingleChromeDevToolsMatch(spec.format, raw); ok {
				prev, _ := legacyToolBaseline(homeDir, spec, m)
				base.ManagedByBrowserLeash = prev != nil
			}
		}
	} else if meta.isActive() && (base.State == ToolStateConfigured || base.State == ToolStateNeedsUpdate) {
		if m, ok := inspectSingleChromeDevToolsMatch(spec.format, raw); ok && m.key == meta.ManagedKey {
			_, base.ManagedByBrowserLeash = matchEntryAgainstManagedAddrs(m.command, m.args, "", meta.allManagedAddrs())
		}
	}
	return base
}

func inspectJSONToolConfig(base ToolStatus, raw []byte, expectedAddr string) ToolStatus {
	root, err := parseStrictJSONObject(raw)
	if err != nil {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has invalid JSON syntax. Fix it first or use Copy config.", base.ConfigPath)
		return base
	}
	serversRaw, exists := root["mcpServers"]
	if !exists {
		base.Detail = fmt.Sprintf("Not configured yet (%s).", base.ConfigPath)
		return base
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has an invalid mcpServers section (expected a JSON object).", base.ConfigPath)
		return base
	}

	matchRes := inspectMCPServersMap(servers)
	if matchRes.invalid != "" {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has %s. Update it manually or use Copy config.", base.ConfigPath, matchRes.invalid)
		return base
	}
	if len(matchRes.matches) == 0 {
		base.Detail = fmt.Sprintf("Not configured yet (%s).", base.ConfigPath)
		return base
	}
	if len(matchRes.matches) > 1 {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has multiple chrome-devtools MCP entries. Remove the extra entry manually or use Copy config.", base.ConfigPath)
		return base
	}

	m := matchRes.matches[0]
	return evaluateMCPArgsStatus(base, m.command, m.args, expectedAddr)
}

func inspectTOMLToolConfig(base ToolStatus, raw string, expectedAddr string) ToolStatus {
	parsedMap, err := validateTOMLConforming(raw)
	if err != nil {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has invalid TOML syntax. Fix it first or use Copy config.", base.ConfigPath)
		return base
	}
	serversRaw, exists := parsedMap["mcp_servers"]
	if !exists {
		base.Detail = fmt.Sprintf("Not configured yet (%s).", base.ConfigPath)
		return base
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has an invalid mcp_servers section.", base.ConfigPath)
		return base
	}

	matchRes := inspectMCPServersMap(servers)
	if matchRes.invalid != "" {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has %s. Update it manually or use Copy config.", base.ConfigPath, matchRes.invalid)
		return base
	}
	if len(matchRes.matches) == 0 {
		base.Detail = fmt.Sprintf("Not configured yet (%s).", base.ConfigPath)
		return base
	}
	if len(matchRes.matches) > 1 {
		base.State = ToolStateInvalidConfig
		base.Detail = fmt.Sprintf("%s has multiple chrome-devtools MCP entries. Remove the extra entry manually or use Copy config.", base.ConfigPath)
		return base
	}

	m := matchRes.matches[0]
	return evaluateMCPArgsStatus(base, m.command, m.args, expectedAddr)
}

func evaluateMCPArgsStatus(base ToolStatus, command string, args []string, expectedAddr string) ToolStatus {
	parsed := parseChromeDevToolsInvocation(command, args)
	if parsed.missingNpmDoubleDash {
		base.State = ToolStateNeedsUpdate
		base.Detail = fmt.Sprintf("Existing npm exec entry in %s is missing '--' before --browserUrl.", base.ConfigPath)
		return base
	}

	urls, missingValue := extractBrowserURLsFromArgs(parsed.childArgs)
	if missingValue {
		base.State = ToolStateNeedsUpdate
		base.Detail = fmt.Sprintf("Incomplete --browserUrl flag in %s.", base.ConfigPath)
		return base
	}
	if len(urls) > 1 {
		base.State = ToolStateNeedsUpdate
		base.Detail = fmt.Sprintf("Multiple --browserUrl flags found in %s.", base.ConfigPath)
		return base
	}

	rawDetected := ""
	if len(urls) == 1 {
		rawDetected = urls[0]
	}
	safeAuthority := sanitizeDetectedAuthority(rawDetected)
	base.DetectedURL = safeAuthority

	if parsed.kind == invExact && browserURLMatchesAddr(rawDetected, expectedAddr) {
		base.State = ToolStateConfigured
		base.Detail = fmt.Sprintf("Configured in %s.", base.ConfigPath)
		return base
	}
	base.State = ToolStateNeedsUpdate
	if safeAuthority != "" {
		base.Detail = fmt.Sprintf("Points to %s instead of http://%s.", safeAuthority, expectedAddr)
	} else if rawDetected != "" {
		base.Detail = fmt.Sprintf("Points to a different endpoint in %s.", base.ConfigPath)
	} else {
		base.Detail = fmt.Sprintf("Existing chrome-devtools entry in %s needs BrowserLeash proxy URL.", base.ConfigPath)
	}
	return base
}

// sanitizeDetectedAuthority returns ONLY a clean scheme://host[:port] authority when rawURL
// carries zero userinfo, path, query, or fragment. Otherwise returns "" so credentials,
// tokens, and paths never leak to the desktop UI.
func sanitizeDetectedAuthority(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	cleanPath := strings.TrimSuffix(u.Path, "/")
	if cleanPath != "" {
		return ""
	}
	host := strings.TrimSpace(u.Host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/@?\\") {
		return ""
	}
	return scheme + "://" + host
}

func upsertJSONMCPConfig(existing []byte, browserURL, expectedAddr, displayPath string) ([]byte, error) {
	root := make(map[string]any)
	if len(strings.TrimSpace(string(existing))) > 0 {
		parsed, err := parseStrictJSONObject(existing)
		if err != nil {
			return nil, fmt.Errorf("%s has invalid JSON syntax. Fix the file first or use Copy config.", displayPath)
		}
		root = parsed
	}

	var servers map[string]any
	if existingServers, exists := root["mcpServers"]; !exists {
		servers = make(map[string]any)
		root["mcpServers"] = servers
	} else {
		m, ok := existingServers.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s has an invalid mcpServers section (expected a JSON object). Fix it first or use Copy config.", displayPath)
		}
		servers = m
	}

	matchRes := inspectMCPServersMap(servers)
	if matchRes.invalid != "" {
		return nil, fmt.Errorf("%s has %s. Update it manually or use Copy config.", displayPath, matchRes.invalid)
	}
	if len(matchRes.matches) > 1 {
		return nil, fmt.Errorf("%s has multiple chrome-devtools MCP entries. Remove the extra entry manually or use Copy config.", displayPath)
	}

	// Update the EXACT detected key in place so an older chrome_devtools/:9222 entry
	// is never left behind alongside a newly created chrome-devtools key!
	targetKey := "chrome-devtools"
	if len(matchRes.matches) == 1 {
		targetKey = matchRes.matches[0].key
	}

	var out []byte
	if len(strings.TrimSpace(string(existing))) > 0 {
		patched, patchErr := patchJSONMCPServerUpsertLossless(existing, targetKey, browserURL)
		if patchErr != nil {
			return nil, fmt.Errorf("could not update JSON for %s: %w", displayPath, patchErr)
		}
		out = patched
	} else {
		entry := map[string]any{
			"command": "npx",
			"args": []string{
				"-y",
				"chrome-devtools-mcp@latest",
				"--browserUrl",
				browserURL,
			},
		}
		servers[targetKey] = entry

		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(root); err != nil {
			return nil, fmt.Errorf("could not encode JSON for %s: %w", displayPath, err)
		}
		out = buf.Bytes()
	}

	// Final self-check: output must parse strictly and match expectedAddr cleanly.
	verified, err := parseStrictJSONObject(out)
	if err != nil {
		return nil, fmt.Errorf("refused to write invalid JSON to %s", displayPath)
	}
	verifiedServers, _ := verified["mcpServers"].(map[string]any)
	verifiedMatch := inspectMCPServersMap(verifiedServers)
	if verifiedMatch.invalid != "" || len(verifiedMatch.matches) != 1 {
		return nil, fmt.Errorf("refused to write unverified JSON to %s", displayPath)
	}
	vParsed := parseChromeDevToolsInvocation(verifiedMatch.matches[0].command, verifiedMatch.matches[0].args)
	vURLs, vMissing := extractBrowserURLsFromArgs(vParsed.childArgs)
	if vParsed.kind != invExact || vParsed.missingNpmDoubleDash || vMissing || len(vURLs) != 1 || !browserURLMatchesAddr(vURLs[0], expectedAddr) {
		return nil, fmt.Errorf("refused to write unverified JSON to %s", displayPath)
	}
	return out, nil
}

// parseStrictJSONObject decodes raw JSON using json.Number (preserving 64-bit integers losslessly),
// rejecting duplicate object keys at any depth, non-object roots, and trailing tokens.
func parseStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictJSONValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON data")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("root JSON value must be an object")
	}
	return obj, nil
}

func decodeStrictJSONValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected JSON object key")
			}
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate JSON key")
			}
			val, err := decodeStrictJSONValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("unclosed JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			elem, err := decodeStrictJSONValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("unclosed JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func extractStringSliceStrict(v any) ([]string, bool) {
	if v == nil {
		return nil, true
	}
	switch arr := v.(type) {
	case []string:
		return append([]string(nil), arr...), true
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func isExactChromeDevToolsMCPPackage(arg string) bool {
	if arg != strings.TrimSpace(arg) || arg == "" {
		return false
	}
	lower := strings.ToLower(arg)
	if lower == "chrome-devtools-mcp" {
		return true
	}
	const prefix = "chrome-devtools-mcp@"
	if !strings.HasPrefix(lower, prefix) {
		return false
	}
	spec := arg[len(prefix):]
	if spec == "" {
		return false
	}
	first := spec[0]
	validStart := (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') ||
		(first >= '0' && first <= '9') || first == '^' || first == '~' ||
		first == '>' || first == '<' || first == '=' || first == '*'
	if !validStart {
		return false
	}
	for i := 0; i < len(spec); i++ {
		c := spec[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '-' || c == '_' || c == '+' ||
			c == '^' || c == '~' || c == '>' || c == '<' || c == '=' || c == '*' || c == '|' || c == ' '
		if !isValid {
			return false
		}
	}
	return true
}

func normalizedCommandBase(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return ""
	}
	// Handle both Unix and Windows path separators regardless of host OS.
	base := trimmed
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	lower := strings.ToLower(base)
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		lower = strings.TrimSuffix(lower, ext)
	}
	return lower
}

type invocationKind int

const (
	invUnrelated invocationKind = iota
	invExact
	invAmbiguous
)

type parsedInvocation struct {
	kind                 invocationKind
	childArgs            []string
	missingNpmDoubleDash bool
}

type runnerFlagArity int

const (
	flagUnknown runnerFlagArity = iota
	flagBool
	flagValue
)

// classifyRunnerFlag resolves option arity strictly per runner with CASE-SENSITIVE
// short AND long flags (never lowercasing flag names before lookup!) so unknown spellings
// like `--TAG` or `--Registry` are NOT treated as known value-taking options.
func classifyRunnerFlag(runner, tok string) runnerFlagArity {
	if eqIdx := strings.IndexByte(tok, '='); eqIdx > 0 {
		// Only treat `--flag=value` as a known self-contained option when the flag name
		// itself is a recognized flag for this runner; unknown `--Foo=bar` returns flagUnknown!
		flagName := tok[:eqIdx]
		if classifyRunnerFlag(runner, flagName) == flagUnknown {
			return flagUnknown
		}
		return flagBool
	}
	isLong := strings.HasPrefix(tok, "--")
	switch runner {
	case "npx", "npm":
		if isLong {
			switch tok {
			case "--yes", "--no", "--quiet", "--silent", "--verbose", "--dd", "--ddd",
				"--no-install", "--prefer-offline", "--prefer-online", "--offline",
				"--no-audit", "--audit", "--no-fund", "--fund",
				"--no-color", "--color", "--no-progress", "--progress",
				"--no-update-notifier", "--update-notifier",
				"--no-workspaces", "--workspaces", "--ws", "--include-workspace-root",
				"--ignore-scripts", "--foreground-scripts",
				"--json", "--parseable", "--long", "--timing",
				"--dry-run", "--force", "--global", "--engine-strict":
				return flagBool
			case "--tag", "--prefix", "--package", "--call",
				"--registry", "--cache", "--userconfig", "--globalconfig",
				"--workspace", "--shell", "--script-shell",
				"--node-options", "--loglevel", "--location", "--umask",
				"--before", "--cpu", "--os", "--libc",
				"--cafile", "--proxy", "--https-proxy", "--noproxy", "--maxsockets":
				return flagValue
			default:
				return flagUnknown
			}
		}
		// Short flags are strictly case-sensitive!
		// Note: `npx` does NOT have a `-t` short alias for `--tag`; leave `-t` unknown so
		// `npx -t other chrome-devtools-mcp` routes to manual review instead of hijacking `other`.
		switch tok {
		case "-y", "-q", "-s", "-d", "-l", "-f", "-g":
			return flagBool
		case "-p", "-c", "-w":
			return flagValue
		default:
			if len(tok) > 2 && tok[0] == '-' {
				for i := 1; i < len(tok); i++ {
					switch tok[i] {
					case 'y', 'q', 's', 'd', 'l', 'f', 'g':
					default:
						return flagUnknown
					}
				}
				return flagBool
			}
			return flagUnknown
		}

	case "pnpm", "pnpx":
		if isLong {
			switch tok {
			case "--recursive", "--workspace-root", "--silent", "--quiet",
				"--offline", "--prefer-offline", "--ignore-scripts",
				"--color", "--no-color", "--shell-mode", "--parallel",
				"--stream", "--aggregate-output", "--prefer-local", "--yes":
				return flagBool
			case "--filter", "--filter-prod", "--dir", "--package",
				"--config", "--store-dir", "--registry", "--loglevel",
				"--reporter", "--workspace-concurrency", "--resume-from",
				"--test-pattern", "--changed-files-ignore-pattern":
				return flagValue
			default:
				return flagUnknown
			}
		}
		// Case-sensitive short flags: `-F` is `--filter <pkg>` (VALUE), `-C` is `--dir <path>` (VALUE),
		// `-w` is `--workspace-root` (BOOL in pnpm!).
		switch tok {
		case "-r", "-w", "-s", "-q", "-g", "-y":
			return flagBool
		case "-F", "-C", "-p":
			return flagValue
		default:
			return flagUnknown
		}

	case "yarn":
		if isLong {
			switch tok {
			case "--quiet", "--silent", "--json":
				return flagBool
			case "--package", "--cwd":
				return flagValue
			default:
				return flagUnknown
			}
		}
		switch tok {
		case "-q", "-s":
			return flagBool
		case "-p":
			return flagValue
		default:
			return flagUnknown
		}

	case "bun", "bunx":
		if isLong {
			switch tok {
			case "--bun", "--smol", "--silent", "--prefer-offline",
				"--prefer-latest", "--no-install", "--yes":
				return flagBool
			case "--cwd", "--config", "--env-file", "--elide-lines":
				return flagValue
			default:
				return flagUnknown
			}
		}
		switch tok {
		case "-b", "-s", "-y":
			return flagBool
		case "-c":
			return flagValue
		default:
			return flagUnknown
		}
	default:
		return flagUnknown
	}
}

func isPackageIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func hasExecutableSuffixAt(lower string, dotPos int) bool {
	rest := lower[dotPos:]
	for _, ext := range []string{".cmd", ".exe", ".bat", ".ps1", ".sh", ".js", ".mjs", ".cjs"} {
		if strings.HasPrefix(rest, ext) {
			after := dotPos + len(ext)
			if after == len(lower) || (!isPackageIdentChar(lower[after]) && lower[after] != '.') {
				return true
			}
		}
	}
	return false
}

// stringMentionsChromeDevToolsMCP reports whether s contains a chrome-devtools-mcp token bounded
// by any non-package delimiter (whitespace, newlines, parentheses, shell operators, quotes, `=`,
// `/` / `\` path separators, `@`, or executable suffixes .cmd/.exe/.bat/.ps1/.sh/.js/.mjs/.cjs).
// Unrelated names like `/opt/not-chrome-devtools-mcp.py` remain false.
func stringMentionsChromeDevToolsMCP(s string) bool {
	lower := strings.ToLower(s)
	const needle = "chrome-devtools-mcp"
	offset := 0
	for {
		idx := strings.Index(lower[offset:], needle)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		beforeOK := pos == 0 || !isPackageIdentChar(lower[pos-1])
		afterPos := pos + len(needle)
		afterOK := afterPos == len(lower)
		if !afterOK {
			next := lower[afterPos]
			if next == '.' {
				afterOK = hasExecutableSuffixAt(lower, afterPos)
			} else {
				afterOK = !isPackageIdentChar(next)
			}
		}
		if beforeOK && afterOK {
			return true
		}
		offset = pos + len(needle)
	}
}

func argsMentionChromeDevToolsMCP(args []string) bool {
	for _, a := range args {
		if stringMentionsChromeDevToolsMCP(a) {
			return true
		}
	}
	return false
}

func isNonExecutableExclusionFlag(runner, tok string) bool {
	// Strictly case-sensitive flag matching (never lowercase `--TAG` or `-f`).
	if strings.HasPrefix(tok, "--") {
		switch runner {
		case "pnpm", "pnpx":
			return tok == "--filter" || tok == "--filter-prod" ||
				strings.HasPrefix(tok, "--filter=") || strings.HasPrefix(tok, "--filter-prod=")
		case "npm", "npx":
			return tok == "--tag" || strings.HasPrefix(tok, "--tag=")
		default:
			return false
		}
	}
	switch runner {
	case "pnpm", "pnpx":
		return tok == "-F" || strings.HasPrefix(tok, "-F=")
	default:
		return false
	}
}

func argsMentionChromeDevToolsMCPExcluding(args []string, excluded map[int]bool) bool {
	for i, a := range args {
		if excluded[i] {
			continue
		}
		if stringMentionsChromeDevToolsMCP(a) {
			return true
		}
	}
	return false
}

func classifyChromeDevToolsInvocation(command string, args []string) invocationKind {
	return parseChromeDevToolsInvocation(command, args).kind
}

// parseChromeDevToolsInvocation strictly parses whether command + args invoke chrome-devtools-mcp
// via a supported runner (npx/pnpx/bunx/npm [flags] exec|x/pnpm [flags] dlx|exec/yarn [flags] dlx|exec/
// bun [flags] x|run) or directly as the chrome-devtools-mcp binary.
//
// Safety invariants:
//   - Case-sensitive per-runner flag arity ensures e.g. `pnpm exec -F chrome-devtools-mcp other`
//     and `npx --tag chrome-devtools-mcp other` consume their option value and NEVER hijack `other`.
//   - Unknown-arity flags (such as `npx -t`), global `--call=...`, positional bin paths
//     (`./node_modules/.bin/chrome-devtools-mcp`), and path segments (`node_modules/chrome-devtools-mcp/...`)
//     fail closed to `invAmbiguous` (manual review required) rather than returning `not_configured`.
//   - For `npm exec` / `npm x`, child flags such as `--browserUrl` MUST follow `--` so npm forwards
//     them to `chrome-devtools-mcp` instead of consuming them; missing `--` sets `missingNpmDoubleDash`.
func parseChromeDevToolsInvocation(command string, args []string) parsedInvocation {
	base := normalizedCommandBase(command)
	if base == "" {
		return parsedInvocation{kind: invUnrelated}
	}
	if base == "chrome-devtools-mcp" {
		return parsedInvocation{kind: invExact, childArgs: args}
	}

	// Track ONLY indices that are cleanly proven to be values of non-executable filter/tag flags
	// (such as `pnpm -F <pkg>` / `--filter <pkg>` or `npm --tag <tag>`). Every other occurrence
	// of `chrome-devtools-mcp` in command or args is caught by the catch-all ambiguity invariant!
	excludedValueIndices := make(map[int]bool)

	fallbackAmbiguousIfMentioned := func() parsedInvocation {
		if stringMentionsChromeDevToolsMCP(command) || argsMentionChromeDevToolsMCPExcluding(args, excludedValueIndices) {
			return parsedInvocation{kind: invAmbiguous}
		}
		return parsedInvocation{kind: invUnrelated}
	}

	startIdx := 0
	isNpmExec := false
	hasGlobalCallFlag := false
	globalCallMentionsPkg := false

	switch base {
	case "npx", "pnpx", "bunx":
		startIdx = 0
	case "npm", "pnpm", "yarn", "bun":
		// Parse known global runner flags before the subcommand using exact raw argv tokens
		// (NO TrimSpace and NO ToLower so `"--tag "`, `"--registry "`, and `pnpm EXEC` are
		// never misparsed as built-in flags/subcommands).
		subIdx := -1
		for i := 0; i < len(args); i++ {
			tok := args[i]
			if tok == "--" {
				return fallbackAmbiguousIfMentioned()
			}
			if !strings.HasPrefix(tok, "-") {
				subIdx = i
				break
			}
			if base == "npm" && (tok == "-c" || tok == "--call") {
				hasGlobalCallFlag = true
				if i+1 < len(args) {
					i++
					if stringMentionsChromeDevToolsMCP(args[i]) {
						globalCallMentionsPkg = true
					}
				}
				continue
			}
			if base == "npm" && (strings.HasPrefix(tok, "--call=") || strings.HasPrefix(tok, "-c=")) {
				hasGlobalCallFlag = true
				eqIdx := strings.IndexByte(tok, '=')
				if eqIdx >= 0 && stringMentionsChromeDevToolsMCP(tok[eqIdx+1:]) {
					globalCallMentionsPkg = true
				}
				continue
			}
			if strings.Contains(tok, "=") && isNonExecutableExclusionFlag(base, tok) {
				excludedValueIndices[i] = true
				continue
			}
			switch classifyRunnerFlag(base, tok) {
			case flagBool:
				continue
			case flagValue:
				if i+1 >= len(args) {
					return fallbackAmbiguousIfMentioned()
				}
				if isNonExecutableExclusionFlag(base, tok) {
					excludedValueIndices[i+1] = true
				}
				i++
				continue
			default:
				return fallbackAmbiguousIfMentioned()
			}
		}
		if subIdx < 0 {
			return fallbackAmbiguousIfMentioned()
		}
		sub := args[subIdx]
		switch base {
		case "npm":
			if sub != "exec" && sub != "x" {
				return fallbackAmbiguousIfMentioned()
			}
			isNpmExec = true
		case "pnpm", "yarn":
			if sub != "dlx" && sub != "exec" {
				return fallbackAmbiguousIfMentioned()
			}
		case "bun":
			if sub != "x" && sub != "run" {
				return fallbackAmbiguousIfMentioned()
			}
		}
		startIdx = subIdx + 1
	default:
		// Catch-all safety invariant (P1.2 / P1.4): any non-runner wrapper (e.g. `sh -c "chrome-devtools-mcp ..."`,
		// `node node_modules/chrome-devtools-mcp/build/src/index.js`) that mentions `chrome-devtools-mcp`
		// fails closed to invAmbiguous so Auto-Connect never leaves a competing :9222 entry active.
		return fallbackAmbiguousIfMentioned()
	}

	packageMatched := false
	packageCount := 0
	hasCallFlag := hasGlobalCallFlag
	callMentionsPkg := globalCallMentionsPkg
	positional := ""
	positionalIdx := -1
	sawDoubleDashBeforePos := false

	for i := startIdx; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			sawDoubleDashBeforePos = true
			if i+1 < len(args) {
				positional = args[i+1]
				positionalIdx = i + 1
			}
			break
		}
		if tok == "-p" || tok == "--package" {
			packageCount++
			if i+1 < len(args) {
				i++
				if isExactChromeDevToolsMCPPackage(args[i]) {
					packageMatched = true
				}
			}
			continue
		}
		if strings.HasPrefix(tok, "--package=") {
			packageCount++
			if isExactChromeDevToolsMCPPackage(tok[len("--package="):]) {
				packageMatched = true
			}
			continue
		}
		if strings.HasPrefix(tok, "-p=") {
			packageCount++
			if isExactChromeDevToolsMCPPackage(tok[len("-p="):]) {
				packageMatched = true
			}
			continue
		}
		if (base == "npx" || base == "npm") && (tok == "-c" || tok == "--call") {
			hasCallFlag = true
			if i+1 < len(args) {
				i++
				if stringMentionsChromeDevToolsMCP(args[i]) {
					callMentionsPkg = true
				}
			}
			continue
		}
		if (base == "npx" || base == "npm") && (strings.HasPrefix(tok, "--call=") || strings.HasPrefix(tok, "-c=")) {
			hasCallFlag = true
			eqIdx := strings.IndexByte(tok, '=')
			if eqIdx >= 0 && stringMentionsChromeDevToolsMCP(tok[eqIdx+1:]) {
				callMentionsPkg = true
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if strings.Contains(tok, "=") && isNonExecutableExclusionFlag(base, tok) {
				excludedValueIndices[i] = true
				continue
			}
			switch classifyRunnerFlag(base, tok) {
			case flagBool:
				continue
			case flagValue:
				if i+1 >= len(args) {
					return fallbackAmbiguousIfMentioned()
				}
				if isNonExecutableExclusionFlag(base, tok) {
					excludedValueIndices[i+1] = true
				}
				i++
				continue
			default:
				if packageMatched || argsMentionChromeDevToolsMCPExcluding(args, excludedValueIndices) {
					return parsedInvocation{kind: invAmbiguous}
				}
				return parsedInvocation{kind: invUnrelated}
			}
		}
		positional = tok
		positionalIdx = i
		break
	}

	if hasCallFlag {
		if packageMatched || callMentionsPkg || argsMentionChromeDevToolsMCPExcluding(args, excludedValueIndices) {
			return parsedInvocation{kind: invAmbiguous}
		}
		return parsedInvocation{kind: invUnrelated}
	}

	isExact := false
	if packageMatched {
		if packageCount == 1 && isExactChromeDevToolsMCPPackage(positional) {
			isExact = true
		} else {
			return parsedInvocation{kind: invAmbiguous}
		}
	} else if isExactChromeDevToolsMCPPackage(positional) {
		if packageCount > 0 {
			return parsedInvocation{kind: invAmbiguous}
		}
		isExact = true
	}

	if !isExact {
		// Catch-all invariant (P1.2): scan ALL global flags, positional bin paths (e.g.
		// `./node_modules/.bin/chrome-devtools-mcp`), and path segments except explicit
		// non-executable filter/tag values (`pnpm -F`, `npx --tag`).
		if stringMentionsChromeDevToolsMCP(command) || argsMentionChromeDevToolsMCPExcluding(args, excludedValueIndices) {
			return parsedInvocation{kind: invAmbiguous}
		}
		return parsedInvocation{kind: invUnrelated}
	}

	var trailing []string
	if positionalIdx >= 0 && positionalIdx+1 < len(args) {
		trailing = args[positionalIdx+1:]
	}

	// P2.1: For `npm exec` / `npm x`, npm consumes flags before `--` as npm config options
	// rather than forwarding them to chrome-devtools-mcp!
	if isNpmExec && !sawDoubleDashBeforePos {
		// Check whether `--` appears in trailing args before any child flags.
		ddIdx := -1
		for idx, a := range trailing {
			if a == "--" {
				ddIdx = idx
				break
			}
		}
		if ddIdx < 0 {
			// No `--` anywhere! If there are any flags (e.g. `--browserUrl`), npm eats them!
			if len(trailing) > 0 {
				return parsedInvocation{
					kind:                 invExact,
					childArgs:            nil,
					missingNpmDoubleDash: true,
				}
			}
			return parsedInvocation{kind: invExact, childArgs: nil}
		}
		// Any `--browserUrl` before `--` is eaten by npm -> flag as missing `--`.
		beforeDD := trailing[:ddIdx]
		if preURLs, preMissing := extractBrowserURLsFromArgs(beforeDD); len(preURLs) > 0 || preMissing {
			return parsedInvocation{
				kind:                 invExact,
				childArgs:            nil,
				missingNpmDoubleDash: true,
			}
		}
		trailing = trailing[ddIdx+1:]
	}

	return parsedInvocation{
		kind:      invExact,
		childArgs: trailing,
	}
}

func extractBrowserURLsFromArgs(args []string) ([]string, bool) {
	var urls []string
	missingValue := false
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		lower := strings.ToLower(arg)
		switch {
		case lower == "--browserurl" || lower == "--browser-url":
			if i+1 < len(args) {
				val := strings.TrimSpace(args[i+1])
				if val == "" || strings.HasPrefix(val, "-") {
					missingValue = true
				} else {
					urls = append(urls, val)
				}
				i++
			} else {
				missingValue = true
			}
		case strings.HasPrefix(lower, "--browserurl="):
			val := strings.TrimSpace(arg[len("--browserurl="):])
			if val == "" {
				missingValue = true
			} else {
				urls = append(urls, val)
			}
		case strings.HasPrefix(lower, "--browser-url="):
			val := strings.TrimSpace(arg[len("--browser-url="):])
			if val == "" {
				missingValue = true
			} else {
				urls = append(urls, val)
			}
		}
	}
	return urls, missingValue
}

// browserURLMatchesAddr strictly compares rawURL against the actual bound host:port authority.
// Different loopback listeners on the same port (e.g. 127.0.0.2:9333 or [::1]:9333 vs 127.0.0.1:9333)
// NEVER count as configured.
func browserURLMatchesAddr(rawURL, expectedAddr string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	cleanPath := strings.TrimSuffix(u.Path, "/")
	if cleanPath != "" {
		return false
	}
	expectedHost, expectedPort, err := net.SplitHostPort(expectedAddr)
	if err != nil || expectedPort == "" {
		return false
	}
	if u.Port() != expectedPort {
		return false
	}
	gotHost := strings.ToLower(strings.TrimSpace(u.Hostname()))
	expHost := strings.ToLower(strings.TrimSpace(expectedHost))
	if gotHost == "" || expHost == "" {
		return false
	}

	expIP, expErr := netip.ParseAddr(expHost)
	gotIP, gotErr := netip.ParseAddr(gotHost)
	if expErr == nil || gotErr == nil {
		return expErr == nil && gotErr == nil && expIP == gotIP
	}
	return gotHost == expHost
}
