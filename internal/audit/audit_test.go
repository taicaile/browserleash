package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestRingBufferAndTail(t *testing.T) {
	l, err := NewLogger("", 3)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer l.Close()

	for i := 1; i <= 5; i++ {
		l.Record(Entry{
			ClientID: "c-1",
			Method:   "DOM.getDocument",
			TargetID: string(rune('0' + i)),
			Decision: DecisionAllow,
		})
	}

	if got := l.TotalCount(); got != 5 {
		t.Fatalf("TotalCount = %d, want 5", got)
	}

	all := l.Tail(10)
	if len(all) != 3 {
		t.Fatalf("len(Tail(10)) = %d, want 3", len(all))
	}
	wantIDs := []string{"3", "4", "5"}
	for i, w := range wantIDs {
		if all[i].TargetID != w {
			t.Fatalf("all[%d].TargetID = %q, want %q", i, all[i].TargetID, w)
		}
	}

	lastTwo := l.Tail(2)
	if len(lastTwo) != 2 || lastTwo[0].TargetID != "4" || lastTwo[1].TargetID != "5" {
		t.Fatalf("Tail(2) = %+v, want targets 4, 5", lastTwo)
	}
}

func TestJSONLFilePersistenceAndPrivacy(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "logs", "audit.jsonl")

	l, err := NewLogger(logPath, 16)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}

	l.Record(Entry{
		ClientID:  "c-1",
		Method:    "Page.navigate",
		TargetID:  "t-1",
		SessionID: "s-1",
		Host:      ExtractHost("https://user:secretpass@Example.COM:8443/reset?token=supersecret#frag"),
		Decision:  DecisionAllow,
	})
	l.Record(Entry{
		ClientID: "c-1",
		Method:   "Input.insertText",
		Host:     "example.com/secret/path?pw=123",
		Decision: DecisionDeny,
		Reason:   "blocked in read-only mode",
	})

	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if got := l.DeniedCount(); got != 1 {
		t.Fatalf("DeniedCount = %d, want 1", got)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(logPath)
		if err != nil {
			t.Fatalf("stat log file: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("audit log permissions = %o, want 0600", perm)
		}
	}

	rawBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	content := string(rawBytes)
	for _, forbidden := range []string{"secretpass", "supersecret", "/reset", "/secret/path", "pw=123", "params"} {
		if strings.Contains(content, forbidden) {
			t.Fatalf("audit log leaked sensitive string %q in:\n%s", forbidden, content)
		}
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	var entries []Entry
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatalf("unmarshal audit line: %v", err)
		}
		entries = append(entries, e)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d JSONL entries, want 2", len(entries))
	}
	if entries[0].Host != "example.com" || entries[1].Host != "example.com" {
		t.Fatalf("sanitized hosts = %q, %q; want example.com", entries[0].Host, entries[1].Host)
	}
}

func TestConcurrentRecord(t *testing.T) {
	l, err := NewLogger("", 64)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer l.Close()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				l.Record(Entry{
					ClientID: "c-race",
					Method:   "DOM.getDocument",
					Decision: DecisionAllow,
				})
			}
		}()
	}
	wg.Wait()

	if got := l.TotalCount(); got != 400 {
		t.Fatalf("TotalCount = %d, want 400", got)
	}
	if len(l.Tail(100)) != 64 {
		t.Fatalf("Tail len = %d, want 64", len(l.Tail(100)))
	}
}

func TestSanitizeHost_RejectsMalformedUserinfoAndPreservesIDN(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://user:TOPSECRET@mail.google.com/mail/u/0/#inbox?tok=1", "mail.google.com"},
		{"user:TOPSECRET@mail.google.com/path", ""},
		{"user:TOPSECRET@mail.google.com", ""},
		{"example.com/account/SECRETpath", "example.com"},
		{"Example.COM:8443/secret", "example.com"},
		{"[::1]:9443/private", "::1"},
		{"bücher.test:8443", "bücher.test"},
		{"bad host name", ""},
		{"evil\\host.com", ""},
	}
	for _, tc := range cases {
		if got := SanitizeHost(tc.in); got != tc.want {
			t.Errorf("SanitizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
