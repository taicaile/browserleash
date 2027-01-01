package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testChecker(url, current string, client *http.Client) *Checker {
	return &Checker{
		Endpoint:              url,
		CurrentVersion:        current,
		HTTPClient:            client,
		allowInsecureLoopback: true,
	}
}

func TestCheck_EnforcesHTTPSByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	badEndpoints := []string{
		srv.URL,
		"http://api.github.com/repos/taicaile/browserleash/releases/latest",
		"ftp://github.com/releases",
		"file:///etc/passwd",
		"https://user:pass@api.github.com/repos/taicaile/browserleash/releases/latest",
	}
	for _, ep := range badEndpoints {
		c := &Checker{Endpoint: ep, CurrentVersion: "0.2.0", HTTPClient: srv.Client()}
		res := c.Check(context.Background())
		if res.Status != StatusError {
			t.Fatalf("expected error for insecure/invalid endpoint %q, got %q", ep, res.Status)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected zero network requests for rejected HTTP endpoint, got %d", hits.Load())
	}
}

func TestCheck_NewerReleaseAvailable_ZeroTelemetryUserAgent(t *testing.T) {
	var gotAccept, gotUA, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotUA = r.Header.Get("User-Agent")
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v0.3.0",
			"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0",
			"draft": false,
			"prerelease": false
		}`))
	}))
	defer srv.Close()

	res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())

	if res.Status != StatusUpdateAvailable {
		t.Fatalf("expected status %q, got %q (msg=%q)", StatusUpdateAvailable, res.Status, res.Message)
	}
	if res.LatestVersion != "0.3.0" {
		t.Fatalf("expected latest version 0.3.0, got %q", res.LatestVersion)
	}
	if res.ReleaseURL != "https://github.com/taicaile/browserleash/releases/tag/v0.3.0" {
		t.Fatalf("unexpected release URL %q", res.ReleaseURL)
	}
	if gotAccept != "application/vnd.github+json" {
		t.Fatalf("expected Accept application/vnd.github+json, got %q", gotAccept)
	}
	if gotUA != UserAgent {
		t.Fatalf("expected versionless User-Agent %q, got %q", UserAgent, gotUA)
	}
	if strings.Contains(gotUA, "0.2.0") {
		t.Fatalf("User-Agent must not leak installed version: %q", gotUA)
	}
	if gotQuery != "" {
		t.Fatalf("expected zero query parameters, got %q", gotQuery)
	}
}

func TestCheck_UpToDate(t *testing.T) {
	cases := []struct {
		name    string
		current string
		latest  string
	}{
		{"equal", "0.2.0", "v0.2.0"},
		{"older_remote", "0.2.0", "v0.1.9"},
		{"prerelease_of_same", "0.2.0", "v0.2.0-rc.1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"tag_name": "` + tc.latest + `",
					"html_url": "https://github.com/taicaile/browserleash/releases/tag/` + tc.latest + `"
				}`))
			}))
			defer srv.Close()

			res := testChecker(srv.URL, tc.current, srv.Client()).Check(context.Background())
			if res.Status != StatusUpToDate {
				t.Fatalf("expected up_to_date, got %q (%q)", res.Status, res.Message)
			}
			if res.Message != "You're up to date (v0.2.0)" {
				t.Fatalf("unexpected message %q", res.Message)
			}
			if res.ReleaseURL != "" {
				t.Fatalf("did not expect release URL when up to date, got %q", res.ReleaseURL)
			}
		})
	}
}

func TestCheck_DraftAndPrereleaseSkipped(t *testing.T) {
	t.Run("draft", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.3.0",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0",
				"draft": true,
				"prerelease": false
			}`))
		}))
		defer srv.Close()

		res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
		if res.Status != StatusNoReleases {
			t.Fatalf("expected draft release to return no_releases, got %q (%q)", res.Status, res.Message)
		}
	})

	t.Run("prerelease_flag", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.3.0-beta.1",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0-beta.1",
				"prerelease": true
			}`))
		}))
		defer srv.Close()

		res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
		if res.Status != StatusUpToDate {
			t.Fatalf("expected prerelease not to trigger stable update, got %q (%q)", res.Status, res.Message)
		}
	})

	t.Run("prerelease_current_upgrades_to_stable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.2.0",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.2.0",
				"draft": false,
				"prerelease": false
			}`))
		}))
		defer srv.Close()

		res := testChecker(srv.URL, "0.2.0-rc.1", srv.Client()).Check(context.Background())
		if res.Status != StatusUpdateAvailable || res.LatestVersion != "0.2.0" {
			t.Fatalf("expected stable v0.2.0 update from 0.2.0-rc.1, got %+v", res)
		}
	})
}

func TestCheck_HTTP404NoPublicReleases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message": "Not Found"}`))
	}))
	defer srv.Close()

	res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
	if res.Status != StatusNoReleases {
		t.Fatalf("expected status %q, got %q", StatusNoReleases, res.Status)
	}
	if res.Message != "No public releases yet" {
		t.Fatalf("unexpected message %q", res.Message)
	}
}

func TestCheck_RefusesRedirects(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
	if redirected {
		t.Fatal("checker followed redirect despite no-redirect policy")
	}
	if res.Status != StatusError {
		t.Fatalf("expected error on redirect, got %q", res.Status)
	}
	if !strings.Contains(strings.ToLower(res.Message), "redirect") {
		t.Fatalf("expected redirect message, got %q", res.Message)
	}
}

func TestCheck_RejectsUntrustedReleaseURL(t *testing.T) {
	badURLs := []string{
		"https://evil.example.com/taicaile/browserleash/releases/tag/v0.3.0",
		"http://github.com/taicaile/browserleash/releases/tag/v0.3.0",
		"https://github.com/other/repo/releases/tag/v0.3.0",
		"https://github.com/taicaile/browserleash/releases/../../other/repo",
		"javascript:alert(1)",
		"",
	}

	for _, bad := range badURLs {
		t.Run(bad, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"tag_name":"v0.3.0","html_url":"` + bad + `"}`))
			}))
			defer srv.Close()

			res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
			if res.Status != StatusError {
				t.Fatalf("expected error for untrusted url %q, got %q", bad, res.Status)
			}
			if res.ReleaseURL != "" {
				t.Fatalf("must not expose untrusted release URL, got %q", res.ReleaseURL)
			}
		})
	}
}

func TestCheck_MalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{not valid json`))
	}))
	defer srv.Close()

	res := testChecker(srv.URL, "0.2.0", srv.Client()).Check(context.Background())
	if res.Status != StatusError {
		t.Fatalf("expected error for malformed JSON, got %q", res.Status)
	}
}

func TestCheck_NetworkFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	srv.Close()

	res := testChecker(closedURL, "0.2.0", nil).Check(context.Background())
	if res.Status != StatusError {
		t.Fatalf("expected error for unreachable endpoint, got %q", res.Status)
	}
	if strings.Contains(res.Message, closedURL) {
		t.Fatalf("message should stay human-friendly without raw transport URLs, got %q", res.Message)
	}
}

func TestCheck_TimeoutPropagation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(80 * time.Millisecond):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"tag_name": "v0.3.0",
				"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0"
			}`))
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	t.Run("checker_timeout_overrides_shorter_client_timeout", func(t *testing.T) {
		shortClient := srv.Client()
		shortClient.Timeout = 20 * time.Millisecond
		c := testChecker(srv.URL, "0.2.0", shortClient)
		c.Timeout = 500 * time.Millisecond

		res := c.Check(context.Background())
		if res.Status != StatusUpdateAvailable || res.LatestVersion != "0.3.0" {
			t.Fatalf("expected custom Checker.Timeout to allow 80ms response, got %+v", res)
		}
	})

	t.Run("context_deadline_overrides_shorter_client_timeout", func(t *testing.T) {
		shortClient := srv.Client()
		shortClient.Timeout = 20 * time.Millisecond
		c := testChecker(srv.URL, "0.2.0", shortClient)

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		res := c.Check(ctx)
		if res.Status != StatusUpdateAvailable || res.LatestVersion != "0.3.0" {
			t.Fatalf("expected context deadline to override shorter HTTPClient.Timeout, got %+v", res)
		}
	})

	t.Run("short_timeout_triggers_timeout_error", func(t *testing.T) {
		c := testChecker(srv.URL, "0.2.0", srv.Client())
		c.Timeout = 20 * time.Millisecond

		res := c.Check(context.Background())
		if res.Status != StatusError || !strings.Contains(strings.ToLower(res.Message), "timed out") {
			t.Fatalf("expected timeout error, got %+v", res)
		}
	})
}

func TestSemVerParsingAndComparison(t *testing.T) {
	a, err := ParseSemVer("v0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseSemVer("0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseSemVer("v0.2.0-rc.1+build.5")
	if err != nil {
		t.Fatal(err)
	}
	if CompareSemVer(a, b) >= 0 {
		t.Fatal("expected 0.2.0 < 0.2.1")
	}
	if CompareSemVer(c, a) >= 0 {
		t.Fatal("expected 0.2.0-rc.1 < 0.2.0")
	}

	// Strict SemVer 2.0.0 rejection cases
	invalid := []string{
		"",
		"0.2",
		"01.2.3",
		"0.02.3",
		"0.2.03",
		"v0.2.0-",
		"v0.2.0+",
		"v0.2.0-01",
		"v0.2.0-rc..1",
		"v0.2.0-rc_1",
		"v0.2.0-rc!1",
		"v0.2.0+build..1",
		"v0.2.0+bad_meta",
		"v0.2.0+bad!meta",
	}
	for _, raw := range invalid {
		if _, err := ParseSemVer(raw); err == nil {
			t.Fatalf("expected ParseSemVer to reject malformed version %q", raw)
		}
	}
}

func TestCompareSemVer_ArbitraryLengthNumericPrerelease(t *testing.T) {
	smaller, err := ParseSemVer("1.0.0-99999999999999999999999999")
	if err != nil {
		t.Fatalf("ParseSemVer smaller: %v", err)
	}
	larger, err := ParseSemVer("1.0.0-100000000000000000000000000")
	if err != nil {
		t.Fatalf("ParseSemVer larger: %v", err)
	}
	alpha, err := ParseSemVer("1.0.0-alpha")
	if err != nil {
		t.Fatalf("ParseSemVer alpha: %v", err)
	}

	if got := CompareSemVer(smaller, larger); got >= 0 {
		t.Fatalf("expected %s < %s numerically, got %d", smaller.Canonical(), larger.Canonical(), got)
	}
	if got := CompareSemVer(larger, smaller); got <= 0 {
		t.Fatalf("expected %s > %s numerically, got %d", larger.Canonical(), smaller.Canonical(), got)
	}
	if got := CompareSemVer(smaller, alpha); got >= 0 {
		t.Fatalf("expected numeric prerelease %s < alphanumeric %s, got %d", smaller.Canonical(), alpha.Canonical(), got)
	}
	if got := CompareSemVer(alpha, smaller); got <= 0 {
		t.Fatalf("expected alphanumeric prerelease %s > numeric %s, got %d", alpha.Canonical(), smaller.Canonical(), got)
	}
}
