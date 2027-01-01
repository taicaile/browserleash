package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/taicaile/browserleash/registry"
)

const (
	toolRestoreStateFilename = "tool_restore_state.json"
	maxRestoreStateBytes     = 2 * 1024 * 1024 // 2 MiB safety cap
)

var (
	errConfigNoOp             = errors.New("tool config already in target state")
	errToolMutationsLockedOut = errors.New("BrowserLeash is quitting.")

	restoreStateMu sync.Mutex
)

// DisconnectToolResult reports the outcome of a 1-click lossless Disconnect / MCP config restore.
type DisconnectToolResult struct {
	Tool                string               `json:"tool"`
	Label               string               `json:"label"`
	ConfigPath          string               `json:"config_path"`
	AlreadyDisconnected bool                 `json:"already_disconnected,omitempty"`
	RestoredPrevious    bool                 `json:"restored_previous,omitempty"`
	RemovedEntry        bool                 `json:"removed_entry,omitempty"`
	Message             string               `json:"message"`
	Statuses            ToolStatusesSnapshot `json:"statuses"`
}

// RestoreAllToolsResult reports the outcome of restoring all BrowserLeash-connected AI tools.
type RestoreAllToolsResult struct {
	NativeQuitPending bool                 `json:"native_quit_pending,omitempty"`
	Restored          []string             `json:"restored"`
	Skipped           []string             `json:"skipped,omitempty"`
	Failed            map[string]string    `json:"failed,omitempty"`
	Message           string               `json:"message"`
	Statuses          ToolStatusesSnapshot `json:"statuses"`
}

type transactionalSaveOptions struct {
	fenced          func() bool
	createIfMissing bool
	createBackup    bool
	skipBackup      *bool
	afterCommit     func(backupWritten bool) error
}

// A native deadline can expire independently of toolOpsMu. Check after
// blocking locks and again just before publishing each staged file. Once
// published, finish verification, recovery and ownership bookkeeping.
func (opts transactionalSaveOptions) writesBlocked() bool {
	return opts.fenced != nil && opts.fenced()
}

// Publish ownership changes while the same target lock still protects the config.
func (opts transactionalSaveOptions) committed(backupWritten bool) (bool, error) {
	if opts.afterCommit != nil {
		return backupWritten, opts.afterCommit(backupWritten)
	}
	return backupWritten, nil
}

type backupCandidate struct {
	suffix      string
	data        []byte
	modTimeNano int64
	hashHex     string
}

type toolRestoreStateFile struct {
	Version int                          `json:"version"`
	Tools   map[string]*toolRestoreEntry `json:"tools"`
}

type toolRestoreEntry struct {
	Tool       string `json:"tool"`
	ConfigPath string `json:"config_path"`
	Format     string `json:"format"`

	FileExisted            bool     `json:"file_existed"`
	HadMCPServers          bool     `json:"had_mcp_servers"`
	HadPriorEntry          *bool    `json:"had_prior_entry"`
	PriorKey               string   `json:"prior_key,omitempty"`
	ManagedKey             string   `json:"managed_key,omitempty"`
	ManagedAddr            string   `json:"managed_addr,omitempty"`
	ManagedAddrs           []string `json:"managed_addrs,omitempty"`
	UpdatedAtUnixNano      int64    `json:"updated_at_unix_nano,omitempty"`
	DisconnectedAtUnixNano int64    `json:"disconnected_at_unix_nano,omitempty"`
	BackupModTimeNano      int64    `json:"backup_mod_time_nano,omitempty"`
	BackupSHA256           string   `json:"backup_sha256,omitempty"`

	// JSON prior baseline stores ONLY command & args (never unrelated sibling fields like env/secrets
	// or multi-megabyte blobs, preventing credential resurrection and oversized state files).
	PriorJSONCommand    string          `json:"prior_json_command,omitempty"`
	PriorJSONArgs       []string        `json:"prior_json_args,omitempty"`
	PriorJSONRawCommand []byte          `json:"prior_json_raw_command,omitempty"`
	PriorJSONHasCommand bool            `json:"prior_json_has_command,omitempty"`
	PriorJSONRawArgs    []byte          `json:"prior_json_raw_args,omitempty"`
	PriorJSONHasArgs    bool            `json:"prior_json_has_args,omitempty"`
	PriorJSONEntry      json.RawMessage `json:"prior_json_entry,omitempty"` // Legacy read-only fallback; never written on new saves.

	// TOML prior baseline stores ONLY command & args (and raw value snippets for comment preservation).
	PriorTOMLCommand    string   `json:"prior_toml_command,omitempty"`
	PriorTOMLArgs       []string `json:"prior_toml_args,omitempty"`
	PriorTOMLHasCommand bool     `json:"prior_toml_has_command,omitempty"`
	PriorTOMLHasArgs    bool     `json:"prior_toml_has_args,omitempty"`
	PriorTOMLRawCommand string   `json:"prior_toml_raw_command,omitempty"`
	PriorTOMLRawArgs    string   `json:"prior_toml_raw_args,omitempty"`
}

func (e *toolRestoreEntry) hasPriorEntry() bool {
	return e.HadPriorEntry != nil && *e.HadPriorEntry
}

func (e *toolRestoreEntry) isActive() bool {
	return e != nil && e.DisconnectedAtUnixNano == 0
}

func (e *toolRestoreEntry) allManagedAddrs() []string {
	if !e.isActive() {
		return nil
	}
	return collectUniqueAddrs(e.ManagedAddr, e.ManagedAddrs)
}

func (e *toolRestoreEntry) jsonCommandAndArgs() (cmd string, hasCmd bool, args []string, hasArgs bool) {
	if e == nil {
		return "", false, nil, false
	}
	if len(e.PriorJSONEntry) == 0 {
		return e.PriorJSONCommand, e.PriorJSONHasCommand, e.PriorJSONArgs, e.PriorJSONHasArgs
	}
	if obj, err := parseStrictJSONObject(e.PriorJSONEntry); err == nil {
		if c, ok := obj["command"].(string); ok {
			cmd = c
			hasCmd = true
		}
		if rawA, exists := obj["args"]; exists {
			if parsedA, ok := extractStringSliceStrict(rawA); ok {
				args = parsedA
				hasArgs = true
			}
		}
	}
	return cmd, hasCmd, args, hasArgs
}

// A port update may move onto the original endpoint. Verify the actual
// invocation against the baseline, rather than blacklisting that endpoint.
func (e *toolRestoreEntry) matchesBaseline(out []byte) bool {
	m, ok := inspectSingleChromeDevToolsMatch(e.Format, out)
	if !ok || m.key != e.PriorKey {
		return false
	}
	if e.Format == "toml" {
		return m.command == e.PriorTOMLCommand && slices.Equal(m.args, e.PriorTOMLArgs)
	}
	return m.command == e.PriorJSONCommand && slices.Equal(m.args, e.PriorJSONArgs)
}

func (e *toolRestoreEntry) clone() *toolRestoreEntry {
	if e == nil {
		return nil
	}
	cp := *e
	if e.ManagedAddrs != nil {
		cp.ManagedAddrs = append([]string(nil), e.ManagedAddrs...)
	}
	if e.PriorJSONArgs != nil {
		cp.PriorJSONArgs = append([]string(nil), e.PriorJSONArgs...)
	}
	if e.PriorJSONRawCommand != nil {
		cp.PriorJSONRawCommand = append([]byte(nil), e.PriorJSONRawCommand...)
	}
	if e.PriorJSONRawArgs != nil {
		cp.PriorJSONRawArgs = append([]byte(nil), e.PriorJSONRawArgs...)
	}
	if e.PriorJSONEntry != nil {
		cp.PriorJSONEntry = append(json.RawMessage(nil), e.PriorJSONEntry...)
	}
	if e.PriorTOMLArgs != nil {
		cp.PriorTOMLArgs = append([]string(nil), e.PriorTOMLArgs...)
	}
	return &cp
}

func collectUniqueAddrs(primary string, extras []string) []string {
	seen := make(map[string]bool, len(extras)+1)
	out := make([]string, 0, len(extras)+1)
	add := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	add(primary)
	for _, a := range extras {
		add(a)
	}
	return out
}

func matchEntryAgainstManagedAddrs(command string, args []string, expectedAddr string, managedAddrs []string) (string, bool) {
	for _, addr := range collectUniqueAddrs(expectedAddr, managedAddrs) {
		st := evaluateMCPArgsStatus(ToolStatus{}, command, args, addr)
		if st.State == ToolStateConfigured {
			return addr, true
		}
	}
	return "", false
}

func isExactBrowserLeashManagedCommand(command string, args []string, addr string) bool {
	if strings.TrimSpace(command) != "npx" || len(args) != 4 {
		return false
	}
	return args[0] == "-y" &&
		args[1] == "chrome-devtools-mcp@latest" &&
		args[2] == "--browserUrl" &&
		browserURLMatchesAddr(args[3], addr)
}

// matchAnyLoopbackBrowserLeashSignature reports whether command+args match BrowserLeash's exact
// generated invocation pointing to any validated loopback http://<host>:<port> authority.
func matchAnyLoopbackBrowserLeashSignature(command string, args []string) (string, bool) {
	if strings.TrimSpace(command) != "npx" || len(args) != 4 {
		return "", false
	}
	if args[0] != "-y" || args[1] != "chrome-devtools-mcp@latest" || args[2] != "--browserUrl" {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(args[3]))
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	if strings.TrimSuffix(u.Path, "/") != "" {
		return "", false
	}
	validated, err := ValidateLoopbackAddr(u.Host)
	if err != nil {
		return "", false
	}
	return validated, true
}

func verifyEntryDisconnectOwnership(m matchedMCPServer, matchedAddr, displayPath string, prior *toolRestoreEntry) error {
	if prior == nil || !isExactBrowserLeashManagedCommand(m.command, m.args, matchedAddr) {
		return fmt.Errorf("%s contains a custom %s configuration that was not created by BrowserLeash. Update or remove it manually.", displayPath, m.key)
	}
	if !isCanonicalChromeDevToolsKey(m.key) && prior.ManagedKey != m.key && prior.PriorKey != m.key {
		return fmt.Errorf("%s contains custom MCP entry %q that was not created by BrowserLeash. Update or remove it manually.", displayPath, m.key)
	}
	return nil
}

func toolRestoreStatePath(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, toolRestoreStateFilename)
}

func loadToolRestoreState(stateDir string) (*toolRestoreStateFile, error) {
	p := toolRestoreStatePath(stateDir)
	if p == "" {
		return &toolRestoreStateFile{Version: 1, Tools: map[string]*toolRestoreEntry{}}, nil
	}

	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return &toolRestoreStateFile{Version: 1, Tools: map[string]*toolRestoreEntry{}}, nil
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, errors.New("tool restore state file is not a regular file")
	}
	if fi.Size() > maxRestoreStateBytes {
		return nil, errors.New("tool restore state file exceeds size limit")
	}

	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	openFI, err := f.Stat()
	if err != nil || !openFI.Mode().IsRegular() || !os.SameFile(fi, openFI) {
		return nil, errors.New("tool restore state file changed while reading")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRestoreStateBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxRestoreStateBytes {
		return nil, errors.New("tool restore state file exceeds size limit")
	}
	if _, err := parseStrictJSONObject(data); err != nil {
		return nil, err
	}
	var st toolRestoreStateFile
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if st.Version != 1 || st.Tools == nil {
		return nil, errors.New("invalid restore state header")
	}
	for tool, e := range st.Tools {
		if e == nil || e.Tool != tool || e.ConfigPath == "" {
			return nil, fmt.Errorf("invalid restore record for %s", tool)
		}
		if !e.isActive() {
			continue
		}
		if _, err := ValidateLoopbackAddr(e.ManagedAddr); err != nil || e.ManagedKey == "" || (e.Format != "json" && e.Format != "toml") {
			return nil, fmt.Errorf("invalid managed configuration for %s", tool)
		}
		// If presence is unknown, lookupToolRestoreEntryStrict requires a
		// matching backup under the target lock before using any baseline.
		if e.HadPriorEntry == nil {
			continue
		}
		if !e.hasPriorEntry() && (e.PriorKey != "" || e.PriorJSONHasCommand || e.PriorTOMLHasCommand || len(e.PriorJSONEntry) > 0) {
			return nil, fmt.Errorf("inconsistent restore baseline for %s", tool)
		}
		if e.hasPriorEntry() {
			if e.Format == "json" && e.PriorJSONHasArgs && e.PriorJSONArgs == nil && len(e.PriorJSONRawArgs) > 0 {
				if err := json.Unmarshal(e.PriorJSONRawArgs, &e.PriorJSONArgs); err != nil {
					return nil, fmt.Errorf("invalid original arguments for %s", tool)
				}
			}
			cmd, hasCmd, args, hasArgs := e.jsonCommandAndArgs()
			if e.Format == "toml" {
				cmd, hasCmd, args, hasArgs = e.PriorTOMLCommand, e.PriorTOMLHasCommand, e.PriorTOMLArgs, e.PriorTOMLHasArgs
			}
			selfReference := len(e.allManagedAddrs()) == 1 && evaluateMCPArgsStatus(ToolStatus{}, cmd, args, e.ManagedAddr).State == ToolStateConfigured
			if e.PriorKey != e.ManagedKey || !hasCmd || cmd == "" || selfReference {
				return nil, fmt.Errorf("invalid restore baseline for %s", tool)
			}
			// Migrate old snapshots in memory. Never serialize the whole entry again.
			if e.Format == "json" {
				e.PriorJSONCommand, e.PriorJSONHasCommand, e.PriorJSONArgs, e.PriorJSONHasArgs = cmd, hasCmd, args, hasArgs
				e.PriorJSONEntry = nil
			}
		}
	}
	return &st, nil
}

// preflightToolRestoreStateWritable verifies before mutating a user's MCP config that
// BrowserLeash can persist restore metadata in stateDir (failing closed on read-only dirs
// or symlinked/corrupt state files instead of silently losing restore history).
func preflightToolRestoreStateWritable(stateDir string) error {
	p := toolRestoreStatePath(stateDir)
	if p == "" {
		return nil
	}
	restoreStateMu.Lock()
	defer restoreStateMu.Unlock()

	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not prepare BrowserLeash restore state directory: %w", err)
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("refusing to use non-regular BrowserLeash restore state file")
		}
		if _, loadErr := loadToolRestoreState(stateDir); loadErr != nil {
			return fmt.Errorf("BrowserLeash restore state file is unreadable: %w", loadErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect BrowserLeash restore state: %w", err)
	}
	probe, err := os.CreateTemp(dir, ".browserleash-restore-probe-*.tmp")
	if err != nil {
		return fmt.Errorf("could not write BrowserLeash restore state (directory not writable): %w", err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)
	return nil
}

func encodeRestoreState(st *toolRestoreStateFile) ([]byte, error) {
	// Store the lossless JSON argument span once. The parsed slice can
	// be reconstructed on load, including when several tools have large args.
	compact := toolRestoreStateFile{Version: st.Version, Tools: make(map[string]*toolRestoreEntry, len(st.Tools))}
	for key, entry := range st.Tools {
		record := *entry
		if len(record.PriorJSONRawArgs) > 0 {
			record.PriorJSONArgs = nil
		}
		compact.Tools[key] = &record
	}
	data, err := json.Marshal(compact)
	if err != nil {
		return nil, err
	}
	if len(data) > maxRestoreStateBytes {
		return nil, errors.New("tool restore state exceeds maximum size limit")
	}
	return data, nil
}

func saveToolRestoreState(stateDir string, st *toolRestoreStateFile) error {
	p := toolRestoreStatePath(stateDir)
	if p == "" {
		return nil
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return errors.New("refusing to overwrite non-regular tool restore state file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if st == nil {
		st = &toolRestoreStateFile{Version: 1, Tools: map[string]*toolRestoreEntry{}}
	}
	st.Version = 1
	if st.Tools == nil {
		st.Tools = map[string]*toolRestoreEntry{}
	}

	data, err := encodeRestoreState(st)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".browserleash-restore-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Reserve room for the backup fingerprint before publishing the new config.
func (c *Controller) checkRestoreSize(entry *toolRestoreEntry) error {
	restoreStateMu.Lock()
	defer restoreStateMu.Unlock()
	st, err := loadToolRestoreState(c.opts.StateDir)
	if err != nil {
		return err
	}
	preview := *entry
	preview.BackupSHA256 = strings.Repeat("0", 64)
	preview.BackupModTimeNano = nowUnixNano()
	st.Tools[entry.Tool] = &preview
	_, err = encodeRestoreState(st)
	return err
}

func (c *Controller) recordToolRestoreEntry(entry *toolRestoreEntry) error {
	if entry == nil || strings.TrimSpace(c.opts.StateDir) == "" {
		return nil
	}
	restoreStateMu.Lock()
	defer restoreStateMu.Unlock()

	st, err := loadToolRestoreState(c.opts.StateDir)
	if err != nil {
		return fmt.Errorf("could not load BrowserLeash restore state: %w", err)
	}
	clean := entry.clone()
	clean.DisconnectedAtUnixNano = 0
	clean.PriorJSONEntry = nil // Never persist full raw object blobs (prevents env/credential & size bloat).
	st.Tools[clean.Tool] = clean
	if err := saveToolRestoreState(c.opts.StateDir, st); err != nil {
		return fmt.Errorf("could not save BrowserLeash restore state: %w", err)
	}
	return nil
}

func (c *Controller) markToolDisconnected(tool string, absPath string) error {
	if strings.TrimSpace(c.opts.StateDir) == "" {
		return nil
	}
	restoreStateMu.Lock()
	defer restoreStateMu.Unlock()

	st, err := loadToolRestoreState(c.opts.StateDir)
	if err != nil {
		return fmt.Errorf("could not load BrowserLeash restore state: %w", err)
	}
	// A disconnect retires the entire backup generation. Retain the backup on
	// disk for manual recovery, but never use it to claim a subsequent manual edit.
	st.Tools[tool] = &toolRestoreEntry{Tool: tool, ConfigPath: filepath.Clean(absPath),
		DisconnectedAtUnixNano: nowUnixNano()}
	if err := saveToolRestoreState(c.opts.StateDir, st); err != nil {
		return fmt.Errorf("could not update BrowserLeash restore state: %w", err)
	}
	return nil
}

func (c *Controller) lookupToolRestoreEntryStrict(homeDir string, spec toolTargetSpec) (*toolRestoreEntry, error) {
	if strings.TrimSpace(c.opts.StateDir) == "" {
		return nil, nil
	}
	restoreStateMu.Lock()
	st, err := loadToolRestoreState(c.opts.StateDir)
	restoreStateMu.Unlock()
	if err != nil {
		return nil, err
	}
	entry := st.Tools[spec.tool]
	if entry == nil || filepath.Clean(entry.ConfigPath) != filepath.Clean(spec.absPath) {
		return nil, nil
	}
	if !entry.isActive() || entry.hasPriorEntry() {
		return entry, nil
	}

	// A missing presence bit is not evidence that BrowserLeash created
	// the server. Recover only from the exact snapshot recorded at Connect.
	if entry.BackupSHA256 != "" {
		for _, cand := range readCandidateBackupsSafe(homeDir, spec.absPath, spec.displayPath) {
			if cand.hashHex != entry.BackupSHA256 {
				continue
			}
			original, ok := extractRestoreEntryFromBytes(spec, cand.data, true, nil)
			if ok && original.hasPriorEntry() && original.PriorKey == entry.ManagedKey {
				original.ManagedKey, original.ManagedAddr, original.ManagedAddrs = entry.ManagedKey, entry.ManagedAddr, entry.ManagedAddrs
				original.UpdatedAtUnixNano = entry.UpdatedAtUnixNano
				original.BackupSHA256, original.BackupModTimeNano = entry.BackupSHA256, entry.BackupModTimeNano
				return original, nil
			}
		}
	}
	if entry.HadPriorEntry == nil {
		return nil, fmt.Errorf("missing original configuration for %s", spec.displayPath)
	}
	return entry, nil
}

// extractRestoreEntryFromBytes parses a pre-BrowserLeash config snapshot (either live bytes
// right before Connect or a .browserleash.bak / legacy .cdpproxy.bak backup file) into a
// minimal lossless surgical restore descriptor (strictly command & args — never unrelated
// sibling fields or large blobs).
func extractRestoreEntryFromBytes(spec toolTargetSpec, raw []byte, fileExisted bool, blockedAddrs []string) (*toolRestoreEntry, bool) {
	entry := &toolRestoreEntry{
		Tool:          spec.tool,
		ConfigPath:    filepath.Clean(spec.absPath),
		Format:        spec.format,
		FileExisted:   fileExisted,
		HadPriorEntry: new(false),
	}
	if !fileExisted || len(strings.TrimSpace(string(raw))) == 0 {
		return entry, true
	}

	switch spec.format {
	case "json":
		root, err := parseStrictJSONObject(raw)
		if err != nil {
			return nil, false
		}
		serversRaw, hasServers := root["mcpServers"]
		entry.HadMCPServers = hasServers
		if !hasServers {
			return entry, true
		}
		servers, ok := serversRaw.(map[string]any)
		if !ok {
			return nil, false
		}
		matchRes := inspectMCPServersMap(servers)
		if matchRes.invalid != "" || len(matchRes.matches) > 1 {
			return nil, false
		}
		if len(matchRes.matches) == 0 {
			return entry, true
		}
		m := matchRes.matches[0]
		if _, pointsToManaged := matchEntryAgainstManagedAddrs(m.command, m.args, "", blockedAddrs); pointsToManaged {
			// Backup/snapshot already points to BrowserLeash itself -> do NOT treat as pre-BrowserLeash custom config.
			return nil, false
		}
		rawObj, ok := servers[m.key].(map[string]any)
		if !ok {
			return nil, false
		}
		rawCmd, hasCmd, rawArgs, hasArgs, _, spansOK := extractJSONEntryRawSpans(raw, m.key)
		entry.HadPriorEntry = new(true)
		entry.PriorKey = m.key
		entry.PriorJSONCommand = m.command
		entry.PriorJSONArgs = append([]string(nil), m.args...)
		if spansOK {
			entry.PriorJSONRawCommand = rawCmd
			entry.PriorJSONHasCommand = hasCmd
			entry.PriorJSONRawArgs = rawArgs
			entry.PriorJSONHasArgs = hasArgs
		} else {
			_, entry.PriorJSONHasCommand = rawObj["command"]
			_, entry.PriorJSONHasArgs = rawObj["args"]
		}
		return entry, true

	case "toml":
		parsedMap, err := validateTOMLConforming(string(raw))
		if err != nil {
			return nil, false
		}
		serversRaw, hasServers := parsedMap["mcp_servers"]
		entry.HadMCPServers = hasServers
		if !hasServers {
			return entry, true
		}
		servers, ok := serversRaw.(map[string]any)
		if !ok {
			return nil, false
		}
		matchRes := inspectMCPServersMap(servers)
		if matchRes.invalid != "" || len(matchRes.matches) > 1 {
			return nil, false
		}
		if len(matchRes.matches) == 0 {
			return entry, true
		}
		m := matchRes.matches[0]
		if _, pointsToManaged := matchEntryAgainstManagedAddrs(m.command, m.args, "", blockedAddrs); pointsToManaged {
			return nil, false
		}
		rawMap, _ := servers[m.key].(map[string]any)
		_, hasCmd := rawMap["command"]
		_, hasArgs := rawMap["args"]
		rawCmd, rawArgs, _ := extractTOMLRawCommandAndArgs(string(raw), m.key)
		entry.HadPriorEntry = new(true)
		entry.PriorKey = m.key
		entry.PriorTOMLCommand = m.command
		entry.PriorTOMLArgs = append([]string(nil), m.args...)
		entry.PriorTOMLHasCommand = hasCmd
		entry.PriorTOMLHasArgs = hasArgs
		entry.PriorTOMLRawCommand = rawCmd
		entry.PriorTOMLRawArgs = rawArgs
		return entry, true

	default:
		return nil, false
	}
}

func encodeJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

// A backup alone cannot prove BrowserLeash created a missing entry. Only
// active metadata can authorize deleting a server on the basis of an empty
// baseline. Recovery from a backup requires a matching prior server.
func selectBackup(spec toolTargetSpec, candidates []backupCandidate, key string, blocked []string) (*toolRestoreEntry, backupCandidate) {
	for _, cand := range candidates {
		if len(bytes.TrimSpace(cand.data)) == 0 {
			continue
		}
		prev, ok := extractRestoreEntryFromBytes(spec, cand.data, true, blocked)
		if !ok || !prev.hasPriorEntry() || prev.PriorKey != key {
			continue
		}
		return prev, cand
	}
	return nil, backupCandidate{}
}

// Legacy installs lack ownership state. Require both the exact generated
// invocation and a matching pre-connect server on a different endpoint.
func legacyToolBaseline(homeDir string, spec toolTargetSpec, m matchedMCPServer) (*toolRestoreEntry, string) {
	old, ok := matchAnyLoopbackBrowserLeashSignature(m.command, m.args)
	if !ok {
		return nil, ""
	}
	prev, cand := selectBackup(spec, readCandidateBackupsSafe(homeDir, spec.absPath, spec.displayPath), m.key, []string{old})
	if prev == nil {
		return nil, ""
	}
	prev.BackupSHA256, prev.BackupModTimeNano = cand.hashHex, cand.modTimeNano
	return prev, old
}

// Called under the target lock after reading the live bytes. A backup supplies
// previous values, never permission to overwrite a customized invocation.
func (c *Controller) resolveDisconnectRestorePlan(homeDir string, spec toolTargetSpec, addr string, live []byte, managedOnly bool) (*toolRestoreEntry, []string, error) {
	meta, err := c.lookupToolRestoreEntryStrict(homeDir, spec)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read restore state for %s: %w", spec.displayPath, err)
	}
	// An explicit disconnect retires ownership, even if the user later
	// recreates the exact same invocation and no backup exists.
	if meta != nil && !meta.isActive() {
		return nil, nil, errConfigNoOp
	}
	// A new listener does not confer ownership of a user's replacement.
	// Only tools without recorded history use the current address as a fallback.
	addrs := meta.allManagedAddrs()
	if meta == nil {
		addrs = []string{addr}
	}
	m, ok := inspectSingleChromeDevToolsMatch(spec.format, live)
	if !ok {
		// The format-specific validator reports syntax and ambiguity errors.
		return nil, addrs, nil
	}
	// Bulk restore must not claim a manually typed endpoint, even if it
	// matches the active port. A verified legacy backup establishes ownership.
	if managedOnly && meta == nil {
		if prev, old := legacyToolBaseline(homeDir, spec, m); prev != nil {
			return prev, []string{old}, nil
		}
		return nil, nil, errConfigNoOp
	}
	if _, pointsToManaged := matchEntryAgainstManagedAddrs(m.command, m.args, "", addrs); !pointsToManaged {
		if meta == nil {
			if prev, old := legacyToolBaseline(homeDir, spec, m); prev != nil {
				return prev, []string{old}, nil
			}
		}
		// Stop before the JSON/TOML editors consider the current listener.
		return nil, nil, errConfigNoOp
	}
	candidates := readCandidateBackupsSafe(homeDir, spec.absPath, spec.displayPath)
	backup, cand := selectBackup(spec, candidates, m.key, addrs)
	if meta != nil {
		if meta.ManagedKey != m.key || meta.Format != spec.format {
			return nil, nil, fmt.Errorf("managed entry changed in %s", spec.displayPath)
		}
		// A later writer may have published a new backup but failed to save its metadata.
		newer := cand.modTimeNano > meta.UpdatedAtUnixNano || (meta.BackupSHA256 != "" && cand.hashHex != meta.BackupSHA256 && cand.modTimeNano >= meta.BackupModTimeNano)
		if backup == nil || cand.suffix != ".browserleash.bak" || !newer {
			return meta, addrs, nil
		}
	} else if backup == nil && len(candidates) > 0 {
		return nil, nil, fmt.Errorf("no valid original backup for %s", spec.displayPath)
	}
	return backup, addrs, nil
}

// DisconnectTool losslessly restores the AI tool's MCP config by reverting or removing ONLY
// the BrowserLeash-managed chrome-devtools entry while preserving every other MCP server and
// user setting edited before or after connecting.
func (c *Controller) DisconnectTool(tool string) (DisconnectToolResult, error) {
	c.toolOpsMu.RLock()
	defer c.toolOpsMu.RUnlock()
	if c.toolMutationsLocked.Load() {
		return DisconnectToolResult{}, errToolMutationsLockedOut
	}
	return c.disconnectToolUnlocked(tool, false)
}

func (c *Controller) disconnectToolUnlocked(tool string, managedOnly bool) (DisconnectToolResult, error) {
	normTool := strings.ToLower(strings.TrimSpace(tool))
	if !registry.Lookup(normTool).AutoFile() {
		return DisconnectToolResult{Statuses: c.GetToolStatuses()}, errors.New("Disconnect is unavailable for this tool.")
	}

	addr, _ := c.currentPinnedListenAddr()
	validatedAddr := DefaultListenAddr
	if v, err := ValidateLoopbackAddr(addr); err == nil {
		validatedAddr = v
	}

	homeDir, err := c.resolvedHomeDir()
	if err != nil || strings.TrimSpace(homeDir) == "" {
		return DisconnectToolResult{Statuses: c.GetToolStatuses()}, errors.New("Could not determine your home directory.")
	}

	spec := resolveToolTarget(normTool, homeDir)
	unlock, err := c.lockToolConfig(spec.absPath)
	if err != nil {
		return DisconnectToolResult{}, err
	}
	defer unlock()

	spec = resolveToolTarget(normTool, homeDir)

	var (
		restoredPrevious bool
		removedEntry     bool
		wasNoOp          bool
	)

	_, err = transactionalModifyConfigFile(
		homeDir,
		spec.absPath,
		spec.displayPath,
		"",
		transactionalSaveOptions{
			fenced:          c.ToolMutationsLocked,
			createIfMissing: false,
			createBackup:    false,
			afterCommit:     func(bool) error { return c.markToolDisconnected(spec.tool, spec.absPath) },
		},
		func(existingBytes []byte, existed bool) ([]byte, error) {
			if !existed || len(strings.TrimSpace(string(existingBytes))) == 0 {
				wasNoOp = true
				return nil, errConfigNoOp
			}

			prior, managedAddrs, planErr := c.resolveDisconnectRestorePlan(homeDir, spec, validatedAddr, existingBytes, managedOnly)
			if planErr != nil {
				wasNoOp = errors.Is(planErr, errConfigNoOp)
				return nil, planErr
			}
			switch spec.format {
			case "json":
				out, restPrev, remEntry, jErr := restoreJSONMCPConfig(existingBytes, validatedAddr, managedAddrs, spec.displayPath, prior)
				if errors.Is(jErr, errConfigNoOp) {
					wasNoOp = true
					return nil, errConfigNoOp
				}
				if jErr != nil {
					return nil, jErr
				}
				restoredPrevious = restPrev
				removedEntry = remEntry
				return out, preflightToolRestoreStateWritable(c.opts.StateDir)
			case "toml":
				out, restPrev, remEntry, tErr := restoreCodexTOML(string(existingBytes), validatedAddr, managedAddrs, spec.displayPath, prior)
				if errors.Is(tErr, errConfigNoOp) {
					wasNoOp = true
					return nil, errConfigNoOp
				}
				if tErr != nil {
					return nil, tErr
				}
				restoredPrevious = restPrev
				removedEntry = remEntry
				return []byte(out), preflightToolRestoreStateWritable(c.opts.StateDir)
			default:
				return nil, errors.New("unsupported tool config format")
			}
		},
		nil,
		nil,
		nil,
	)
	// Bulk restore discards individual snapshots and verifies the final state
	// once. Avoid repeating host discovery for every tool under state.lock.
	var statuses ToolStatusesSnapshot
	if !managedOnly {
		statuses = c.GetToolStatuses()
	}
	if err != nil {
		return DisconnectToolResult{
			Tool:       spec.tool,
			Label:      spec.label,
			ConfigPath: spec.displayPath,
			Statuses:   statuses,
		}, err
	}

	if wasNoOp {
		return DisconnectToolResult{
			Tool:                spec.tool,
			Label:               spec.label,
			ConfigPath:          spec.displayPath,
			AlreadyDisconnected: true,
			Message:             fmt.Sprintf("%s is already disconnected.", spec.label),
			Statuses:            statuses,
		}, nil
	}

	var msg string
	if restoredPrevious {
		msg = fmt.Sprintf("Disconnected %s and restored its original MCP config in %s. %s", spec.label, spec.displayPath, spec.restartHint)
	} else {
		msg = fmt.Sprintf("Disconnected %s from BrowserLeash in %s. %s", spec.label, spec.displayPath, spec.restartHint)
	}

	return DisconnectToolResult{
		Tool:             spec.tool,
		Label:            spec.label,
		ConfigPath:       spec.displayPath,
		RestoredPrevious: restoredPrevious,
		RemovedEntry:     removedEntry,
		Message:          msg,
		Statuses:         statuses,
	}, nil
}

// DisconnectAllTools losslessly restores every AI tool currently configured for BrowserLeash.
// Tools that are not connected to BrowserLeash are skipped untouched. If one tool fails
// (for example due to malformed syntax), the remaining tools are still restored cleanly.
func (c *Controller) DisconnectAllTools() RestoreAllToolsResult {
	c.toolOpsMu.RLock()
	defer c.toolOpsMu.RUnlock()
	return c.disconnectAllToolsUnlocked()
}

// DisconnectAllToolsForQuit overrides the user's quit preference, but uses
// the same managed-only scope as normal quit and retry.
func (c *Controller) DisconnectAllToolsForQuit() RestoreAllToolsResult {
	c.toolOpsMu.Lock()
	defer c.toolOpsMu.Unlock()
	return c.restoreForQuitLocked()
}

// PrepareNormalQuit serializes the final preference read and restore with
// tool mutations. Strict mode does not read or edit MCP files.
func (c *Controller) PrepareNormalQuit() RestoreAllToolsResult {
	c.quitPrefsMu.Lock()
	defer c.quitPrefsMu.Unlock()
	c.toolOpsMu.Lock()
	defer c.toolOpsMu.Unlock()

	c.mu.Lock()
	srv := c.srv
	c.mu.Unlock()
	var res RestoreAllToolsResult
	err := srv.WithQuitBehavior(c.opts.StateDir, func(behavior string) {
		c.mu.Lock()
		c.quitBehavior = behavior
		c.mu.Unlock()
		if behavior == QuitBehaviorKeepProtected {
			c.FenceToolMutations()
			return
		}
		res = c.restoreForQuitLocked()
	})
	if err != nil {
		return RestoreAllToolsResult{Failed: map[string]string{"quit_behavior": err.Error()}, Message: "Could not verify the quit preference.", Statuses: c.GetToolStatuses()}
	}
	return res
}

// FenceToolMutations rejects queued writes even during a forced exit.
func (c *Controller) FenceToolMutations() { c.toolMutationsLocked.Store(true) }

func (c *Controller) restoreForQuitLocked() RestoreAllToolsResult {
	res := c.disconnectAllToolsUnlocked()
	if len(res.Failed) == 0 && res.Statuses.ManagedCount != 0 {
		res.Failed = map[string]string{"restore_state": "A managed tool still points to BrowserLeash. Retry after checking its configuration."}
		res.Message = "Could not verify the restored tools."
	}
	if len(res.Failed) == 0 {
		c.toolMutationsLocked.Store(true)
	}
	return res
}

// ToolMutationsLocked reports whether tool configuration mutations have been locked for quit.
func (c *Controller) ToolMutationsLocked() bool {
	return c.toolMutationsLocked.Load()
}

func (c *Controller) disconnectAllToolsUnlocked() RestoreAllToolsResult {
	if c.toolMutationsLocked.Load() {
		return RestoreAllToolsResult{Failed: map[string]string{"quit": errToolMutationsLockedOut.Error()}, Message: errToolMutationsLockedOut.Error()}
	}
	var supported []string
	for _, t := range registry.Tools {
		if t.AutoFile() {
			supported = append(supported, t.ID)
		}
	}
	res := RestoreAllToolsResult{
		Restored: make([]string, 0),
	}

	// Fail closed if BrowserLeash's restore state file exists and is corrupt/unreadable so
	// RestoreAllToolsAndQuit can NEVER report success and quit while a stale-port managed
	// entry (e.g. :9333 after port change to :9444) remains configured!
	if strings.TrimSpace(c.opts.StateDir) != "" {
		restoreStateMu.Lock()
		state, stateErr := loadToolRestoreState(c.opts.StateDir)
		restoreStateMu.Unlock()
		if stateErr != nil {
			res.Failed = map[string]string{
				"restore_state": fmt.Sprintf("BrowserLeash restore state is corrupted or unreadable (%v). Repair it before retrying.", stateErr),
			}
			res.Statuses = c.GetToolStatuses()
			res.Message = "Could not verify BrowserLeash restore state."
			return res
		}
		// A malformed managed config must still surface an error. For
		// legacy tools, require a verified baseline before trying to edit.
		home, err := c.resolvedHomeDir()
		if err == nil && home != "" {
			supported = slices.DeleteFunc(supported, func(id string) bool {
				if entry := state.Tools[id]; entry != nil {
					return !entry.isActive()
				}
				spec := resolveToolTarget(id, home)
				raw, _, err := readRegularConfigFileSafe(home, spec.absPath, spec.displayPath)
				if err != nil {
					return true
				}
				m, ok := inspectSingleChromeDevToolsMatch(spec.format, raw)
				if !ok {
					return true
				}
				prior, _ := legacyToolBaseline(home, spec, m)
				return prior == nil
			})
		}
	}

	for _, id := range supported {
		// Native termination may expire while an earlier file is being read.
		if c.toolMutationsLocked.Load() {
			res.Failed = map[string]string{"quit": errToolMutationsLockedOut.Error()}
			res.Message = errToolMutationsLockedOut.Error()
			return res
		}
		dRes, err := c.disconnectToolUnlocked(id, true)
		if err != nil {
			if res.Failed == nil {
				res.Failed = make(map[string]string)
			}
			res.Failed[id] = err.Error()
			continue
		}
		if dRes.AlreadyDisconnected {
			res.Skipped = append(res.Skipped, id)
			continue
		}
		res.Restored = append(res.Restored, dRes.Label)
	}

	res.Statuses = c.GetToolStatuses()
	switch {
	case len(res.Failed) > 0 && len(res.Restored) > 0:
		res.Message = fmt.Sprintf("Restored %d tool(s); %d tool(s) could not be updated automatically.", len(res.Restored), len(res.Failed))
	case len(res.Failed) > 0:
		res.Message = fmt.Sprintf("Could not restore %d tool(s) automatically.", len(res.Failed))
	case len(res.Restored) == 0:
		res.Message = "No AI tools were connected to BrowserLeash."
	case len(res.Restored) == 1:
		res.Message = fmt.Sprintf("Restored %s to its pre-BrowserLeash config.", res.Restored[0])
	default:
		res.Message = fmt.Sprintf("Restored %d AI tools to their pre-BrowserLeash configs.", len(res.Restored))
	}
	return res
}

func restoreJSONMCPConfig(
	existing []byte,
	expectedAddr string,
	managedAddrs []string,
	displayPath string,
	prior *toolRestoreEntry,
) ([]byte, bool, bool, error) {
	if len(strings.TrimSpace(string(existing))) == 0 {
		return nil, false, false, errConfigNoOp
	}

	root, err := parseStrictJSONObject(existing)
	if err != nil {
		return nil, false, false, fmt.Errorf("%s has invalid JSON syntax. Fix it first before disconnecting.", displayPath)
	}

	serversRaw, exists := root["mcpServers"]
	if !exists {
		return nil, false, false, errConfigNoOp
	}
	servers, ok := serversRaw.(map[string]any)
	if !ok {
		return nil, false, false, fmt.Errorf("%s has an invalid mcpServers section (expected a JSON object). Fix it first before disconnecting.", displayPath)
	}

	matchRes := inspectMCPServersMap(servers)
	if matchRes.invalid != "" {
		return nil, false, false, fmt.Errorf("%s has %s. Update it manually so no settings are lost.", displayPath, matchRes.invalid)
	}
	if len(matchRes.matches) == 0 {
		return nil, false, false, errConfigNoOp
	}
	if len(matchRes.matches) > 1 {
		return nil, false, false, fmt.Errorf("%s has multiple chrome-devtools MCP entries. Update it manually so no settings are lost.", displayPath)
	}

	m := matchRes.matches[0]
	matchedAddr, pointsToManaged := matchEntryAgainstManagedAddrs(m.command, m.args, expectedAddr, managedAddrs)
	if !pointsToManaged {
		return nil, false, false, errConfigNoOp
	}

	// Enforce explicit ownership before deleting or mutating custom aliases or unmanaged entries.
	if err := verifyEntryDisconnectOwnership(m, matchedAddr, displayPath, prior); err != nil {
		return nil, false, false, err
	}

	allBlockedAddrs := collectUniqueAddrs(expectedAddr, managedAddrs)
	restoredPrevious := false
	removedEntry := false
	var out []byte

	if prior != nil && prior.hasPriorEntry() && prior.Format == "json" {
		pCmd, pHasCmd, pArgs, pHasArgs := prior.jsonCommandAndArgs()
		if !pHasCmd {
			return nil, false, false, fmt.Errorf("missing original command for %s", displayPath)
		}
		patched, patchErr := patchJSONMCPServerRestoreLossless(
			existing,
			m.key,
			pCmd,
			prior.PriorJSONRawCommand,
			pHasCmd,
			pArgs,
			prior.PriorJSONRawArgs,
			pHasArgs,
		)
		if patchErr != nil {
			return nil, false, false, fmt.Errorf("could not losslessly restore %s: %w", displayPath, patchErr)
		}
		out = patched
		restoredPrevious = true
	} else {
		// Without a prior entry we can only remove the generated command
		// and args. Deleting the object must not discard later user edits.
		if entry, ok := servers[m.key].(map[string]any); !ok || len(entry) != 2 {
			return nil, false, false, fmt.Errorf("%s contains additional settings in %s. Move them before disconnecting to avoid losing edits.", displayPath, m.key)
		}
		deleteEmptyMCPServers := prior != nil && !prior.HadMCPServers
		patched, patchErr := patchJSONMCPServerDeleteLossless(existing, m.key, deleteEmptyMCPServers)
		if patchErr != nil {
			return nil, false, false, fmt.Errorf("could not losslessly remove BrowserLeash entry from %s: %w", displayPath, patchErr)
		}
		out = patched
		removedEntry = true
	}

	if removedEntry {
		for _, addr := range allBlockedAddrs {
			verifiedSt := inspectJSONToolConfig(ToolStatus{ConfigPath: displayPath}, out, addr)
			if verifiedSt.State == ToolStateConfigured || verifiedSt.State == ToolStateInvalidConfig {
				return nil, false, false, fmt.Errorf("refused to write unverified JSON restore to %s", displayPath)
			}
		}
	} else if !prior.matchesBaseline(out) {
		return nil, false, false, fmt.Errorf("could not verify the original JSON entry in %s", displayPath)
	}
	return out, restoredPrevious, removedEntry, nil
}

// nowUnixNano returns the current wall clock timestamp in nanoseconds (used for freshness checks).
func nowUnixNano() int64 {
	return time.Now().UnixNano()
}
