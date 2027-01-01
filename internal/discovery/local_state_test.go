package discovery

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLocalStateProfileNamePrivacyAndSelection(t *testing.T) {
	t.Run("uses last_used info_cache name and ignores user_name and gaia_name", func(t *testing.T) {
		raw := []byte(`{
			"profile": {
				"last_used": "Default",
				"last_active_profiles": ["Profile 1"],
				"info_cache": {
					"Default": {
						"name": "Taylor",
						"user_name": "person@example.invalid",
						"gaia_name": "Full Legal Name"
					},
					"Profile 1": {
						"name": "Work"
					}
				}
			}
		}`)
		got := ParseLocalStateProfileName(raw)
		if got != "Taylor" {
			t.Fatalf("expected Taylor, got %q", got)
		}
	})

	t.Run("falls back to last_active_profiles when last_used missing", func(t *testing.T) {
		raw := []byte(`{
			"profile": {
				"last_active_profiles": ["Profile 2"],
				"info_cache": {
					"Profile 2": {
						"name": "Work"
					}
				}
			}
		}`)
		if got := ParseLocalStateProfileName(raw); got != "Work" {
			t.Fatalf("expected Work, got %q", got)
		}
	})

	t.Run("strictly rejects emails and @ signs even inside info_cache name", func(t *testing.T) {
		raw := []byte(`{
			"profile": {
				"last_used": "Default",
				"info_cache": {
					"Default": {
						"name": "user@example.invalid",
						"user_name": "other@example.invalid"
					}
				}
			}
		}`)
		if got := ParseLocalStateProfileName(raw); got != "" {
			t.Fatalf("expected email-like name to be rejected, got %q", got)
		}
	})

	t.Run("never falls back to user_name or gaia_name when name is empty", func(t *testing.T) {
		raw := []byte(`{
			"profile": {
				"last_used": "Default",
				"info_cache": {
					"Default": {
						"name": "",
						"user_name": "taylor@example.invalid",
						"gaia_name": "Taylor Example"
					}
				}
			}
		}`)
		if got := ParseLocalStateProfileName(raw); got != "" {
			t.Fatalf("expected empty result when info_cache.name is empty, got %q", got)
		}
	})

	t.Run("omits generic names like Person 1 and Default", func(t *testing.T) {
		for _, generic := range []string{"Person 1", "person 1", "Default", "default", "Guest", "System Profile", "Your Chrome"} {
			raw := []byte(fmt.Sprintf(`{"profile":{"last_used":"Default","info_cache":{"Default":{"name":%q}}}}`, generic))
			if got := ParseLocalStateProfileName(raw); got != "" {
				t.Fatalf("expected generic name %q to be omitted, got %q", generic, got)
			}
		}
	})

	t.Run("rejects Unicode controls, bidi format chars, separators, compatibility @ forms before trimming, and caps at 32 runes", func(t *testing.T) {
		rejected := []struct {
			desc string
			val  string
		}{
			{"embedded newline", "Bad\nName"},
			{"leading newline before trim", "\nTaylor"},
			{"trailing tab before trim", "Taylor\t"},
			{"NUL control", "Bad\x00Name"},
			{"C1 control U+009B embedded", "Rob\u009bert"},
			{"C1 control U+009B leading", "\u009bTaylor"},
			{"bidi RLO U+202E", "Taylor\u202e2229"},
			{"bidi isolate U+2066", "\u2066Taylor\u2069"},
			{"ZWJ format U+200D", "Rob\u200dert"},
			{"line separator U+2028", "Rob\u2028ert"},
			{"paragraph separator U+2029", "Rob\u2029ert"},
			{"fullwidth @ U+FF20", "user\uff20example.invalid"},
			{"small @ U+FE6B", "user\ufe6bexample.invalid"},
			{"slash path", "/home/alice/Work"},
			{"backslash path", "C:\\Users\\alice"},
			{"fullwidth slash", "Users\uff0fWork"},
		}
		for _, tc := range rejected {
			if got := SanitizeProfileDisplayName(tc.val); got != "" {
				t.Fatalf("expected %s (%q) to be rejected, got %q", tc.desc, tc.val, got)
			}
		}
		if got := SanitizeProfileDisplayName("  Work  "); got != "Work" {
			t.Fatalf("expected ASCII space trimming to preserve Work, got %q", got)
		}
		longName := strings.Repeat("A", 48)
		got := SanitizeProfileDisplayName(longName)
		if len([]rune(got)) != 32 {
			t.Fatalf("expected 32-rune cap, got %d (%q)", len([]rune(got)), got)
		}
	})

	t.Run("malformed JSON fails soft to empty string", func(t *testing.T) {
		if got := ParseLocalStateProfileName([]byte(`{not valid json`)); got != "" {
			t.Fatalf("expected malformed JSON to fail soft, got %q", got)
		}
	})
}

func TestReadProfileDisplayNameSizeBoundAndIntegration(t *testing.T) {
	t.Run("rejects oversized Local State exceeding 4 MiB", func(t *testing.T) {
		dir := t.TempDir()
		oversized := make([]byte, maxLocalStateBytes+1024)
		for i := range oversized {
			oversized[i] = ' '
		}
		if err := os.WriteFile(filepath.Join(dir, "Local State"), oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := ReadProfileDisplayName(context.Background(), dir, nil); got != "" {
			t.Fatalf("expected oversized Local State to return empty string, got %q", got)
		}
	})

	t.Run("Discover and ProbeChromeDebugging expose clean Local State profile name", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/json/version" {
				_, _ = fmt.Fprintf(w, `{"Browser":"Chrome/136.0.0.0","webSocketDebuggerUrl":"ws://%s/devtools/browser/abc"}`, r.Host)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		port := srv.Listener.Addr().(*net.TCPAddr).Port

		home := t.TempDir()
		chromeDir := filepath.Join(home, "Library", "Application Support", "Google", "Chrome")
		if err := os.MkdirAll(chromeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(chromeDir, "DevToolsActivePort"),
			[]byte(fmt.Sprintf("%d\n/devtools/browser/abc\n", port)),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(
			filepath.Join(chromeDir, "Local State"),
			[]byte(`{"profile":{"last_used":"Default","info_cache":{"Default":{"name":"Taylor","user_name":"private@example.invalid"}}}}`),
			0o600,
		); err != nil {
			t.Fatal(err)
		}

		ep, err := Discover(context.Background(), Options{
			GOOS:        "darwin",
			HomeDir:     home,
			Browser:     BrowserChrome,
			FallbackURL: "http://127.0.0.1:1",
		})
		if err != nil {
			t.Fatalf("Discover failed: %v", err)
		}
		if ep.ProfileName != "Taylor" {
			t.Fatalf("expected Endpoint.ProfileName=Taylor, got %q", ep.ProfileName)
		}

		st := ProbeChromeDebugging(context.Background(), ProbeOptions{
			GOOS:         "darwin",
			HomeDir:      home,
			Browser:      BrowserChrome,
			FallbackPort: -1,
			DetectBrowser: func(context.Context, Browser) (bool, string) {
				return true, "chrome"
			},
		})
		if st.State != ChromeDebugReady || st.ProfileName != "Taylor" || st.Port != port {
			t.Fatalf("expected ready probe with ProfileName=Taylor port=%d, got %+v", port, st)
		}
	})
}
