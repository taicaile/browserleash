package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func tlsChecker(srv *httptest.Server, current string) *Checker {
	return &Checker{
		Endpoint:       srv.URL,
		CurrentVersion: current,
		HTTPClient:     srv.Client(),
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

func TestCheck_NewerReleaseAvailable(t *testing.T) {
	var gotAccept, gotUA string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v0.3.0",
			"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0",
			"draft": false,
			"prerelease": false
		}`))
	}))
	defer srv.Close()

	res := tlsChecker(srv, "0.2.0").Check(context.Background())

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
		t.Fatalf("User-Agent must not contain installed version: %q", gotUA)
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
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"tag_name": "` + tc.latest + `",
					"html_url": "https://github.com/taicaile/browserleash/releases/tag/` + tc.latest + `"
				}`))
			}))
			defer srv.Close()

			res := tlsChecker(srv, tc.current).Check(context.Background())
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

func TestCheck_PrereleaseIgnoredForStable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v0.3.0-beta.1",
			"html_url": "https://github.com/taicaile/browserleash/releases/tag/v0.3.0-beta.1",
			"prerelease": true
		}`))
	}))
	defer srv.Close()

	res := tlsChecker(srv, "0.2.0").Check(context.Background())
	if res.Status != StatusUpToDate {
		t.Fatalf("expected prerelease not to trigger stable update, got %q (%q)", res.Status, res.Message)
	}
}

func TestCheck_HTTP404NoPublicReleases(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message": "Not Found"}`))
	}))
	defer srv.Close()

	res := tlsChecker(srv, "0.2.0").Check(context.Background())
	if res.Status != StatusNoReleases {
		t.Fatalf("expected status %q, got %q", StatusNoReleases, res.Status)
	}
	if res.Message != "No public releases yet" {
		t.Fatalf("unexpected message %q", res.Message)
	}
}

func TestCheck_RefusesRedirects(t *testing.T) {
	redirected := false
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer srv.Close()

	res := tlsChecker(srv, "0.2.0").Check(context.Background())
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
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"tag_name":"v0.3.0","html_url":"` + bad + `"}`))
			}))
			defer srv.Close()

			res := tlsChecker(srv, "0.2.0").Check(context.Background())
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
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{not valid json`))
	}))
	defer srv.Close()

	res := tlsChecker(srv, "0.2.0").Check(context.Background())
	if res.Status != StatusError {
		t.Fatalf("expected error for malformed JSON, got %q", res.Status)
	}
}

func TestCheck_NetworkFailure(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := srv.URL
	client := srv.Client()
	srv.Close()

	res := (&Checker{Endpoint: closedURL, CurrentVersion: "0.2.0", HTTPClient: client}).Check(context.Background())
	if res.Status != StatusError {
		t.Fatalf("expected error for unreachable endpoint, got %q", res.Status)
	}
	if strings.Contains(res.Message, closedURL) {
		t.Fatalf("message should stay human-friendly without raw transport URLs, got %q", res.Message)
	}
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
}
