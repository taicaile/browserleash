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

func TestTailDeniedSurvivesAllowedChatter(t *testing.T) {
	l, err := NewLogger("", 4)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer l.Close()

	l.Record(Entry{
		ClientID: "c-1",
		Method:   "Target.attachToTarget",
		Host:     "mail.google.com",
		Decision: DecisionDeny,
		Reason:   "blocked by domain policy",
	})
	l.Record(Entry{
		ClientID: "c-1",
		Method:   "Input.dispatchMouseEvent",
		Host:     "docs.google.com",
		Decision: DecisionDeny,
		Reason:   "method Input.dispatchMouseEvent blocked in read-only mode (Input.*)",
	})
	l.Record(Entry{
		ClientID: "c-1",
		Method:   "Network.getCookies",
		Host:     "bank.example.com",
		Decision: DecisionDeny,
		Reason:   "unscoped credential method blocked",
	})

	// Flood with allowed chatter far exceeding the 4-entry main ring buffer.
	for i := 0; i < 40; i++ {
		l.Record(Entry{
			ClientID: "c-1",
			Method:   "DOM.getDocument",
			Host:     "docs.google.com",
			Decision: DecisionAllow,
		})
	}

	if got := l.DeniedCount(); got != 3 {
		t.Fatalf("DeniedCount = %d, want 3", got)
	}
	if got := l.TotalCount(); got != 43 {
		t.Fatalf("TotalCount = %d, want 43", got)
	}

	recent := l.Tail(10)
	if len(recent) != 4 {
		t.Fatalf("len(Tail(10)) = %d, want 4", len(recent))
	}
	for i, e := range recent {
		if e.Decision != DecisionAllow {
			t.Fatalf("expected main ring tail[%d] to be allow after chatter, got %+v", i, e)
		}
	}

	denied := l.TailDenied(10)
	if len(denied) != 3 {
		t.Fatalf("len(TailDenied(10)) = %d, want 3", len(denied))
	}
	wantMethods := []string{"Target.attachToTarget", "Input.dispatchMouseEvent", "Network.getCookies"}
	for i, want := range wantMethods {
		if denied[i].Method != want || denied[i].Decision != DecisionDeny {
			t.Fatalf("denied[%d] = %+v, want method %q deny", i, denied[i], want)
		}
	}

	lastTwo := l.TailDenied(2)
	if len(lastTwo) != 2 || lastTwo[0].Method != "Input.dispatchMouseEvent" || lastTwo[1].Method != "Network.getCookies" {
		t.Fatalf("TailDenied(2) = %+v", lastTwo)
	}

	// Recording beyond deniedRing capacity (4) rolls over oldest denied entry while keeping DeniedCount exact.
	l.Record(Entry{ClientID: "c-1", Method: "Page.navigate", Host: "secret.example.com", Decision: DecisionDeny, Reason: "blocked by domain policy"})
	l.Record(Entry{ClientID: "c-1", Method: "Runtime.evaluate", Host: "docs.google.com", Decision: DecisionDeny, Reason: "denied_by_user"})

	if got := l.DeniedCount(); got != 5 {
		t.Fatalf("DeniedCount after rollover = %d, want 5", got)
	}
	rolled := l.TailDenied(0)
	if len(rolled) != 4 {
		t.Fatalf("len(TailDenied(0)) after rollover = %d, want 4", len(rolled))
	}
	if rolled[0].Method != "Input.dispatchMouseEvent" || rolled[3].Method != "Runtime.evaluate" {
		t.Fatalf("unexpected rollover order: %+v", rolled)
	}
}
