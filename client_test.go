package vciycli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestStripCredentialsAndKEVGate(t *testing.T) {
	raw := `resolved "https://deploy_user:secret_token_123@npm.pkg.github.com/acme/pkg.tgz"`
	got := StripCredentials(raw)
	if strings.Contains(got, "secret_token_123") || strings.Contains(got, "deploy_user") {
		t.Fatalf("StripCredentials leaked userinfo: %q", got)
	}

	kevInside := 1
	broken := 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ci/evaluate" {
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(EvaluateResponse{
			RecordsAsOf: "2026-12-19",
			Counts: Counts{
				Findings:  9,
				Outside:   5,
				Unknown:   0,
				Inside:    4,
				KEVInside: &kevInside,
			},
			VEX: VEXSummary{
				Statements:    3,
				PremiseBroken: &broken,
			},
			RowsURL: "https://app.vciy.com/ci/run/r_test",
		})
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, "vciyci_test")
	resp, err := cli.Evaluate(context.Background(), EvaluateRequest{
		Repo:  "VoxellInc/vciy-cli",
		Files: []FileInput{{Path: "go.mod", Content: "module example.com/demo\n"}},
	})
	if err != nil {
		t.Fatalf("Evaluate error: %v", err)
	}
	failures := KEVGateFailures(*resp)
	if len(failures) != 2 {
		t.Fatalf("expected 2 KEV gate failures, got %+v", failures)
	}
	rep := FormatReport(*resp, true)
	if !strings.Contains(rep, "https://app.vciy.com/ci/run/r_test") || !strings.Contains(rep, "check fails:") {
		t.Fatalf("unexpected report output:\n%s", rep)
	}
}

func TestCanonicalHubsAndZeroEmDashes(t *testing.T) {
	wantURLs := []string{
		"https://vciy.com/verify",
		"https://vciy.com/leaderboard",
		"https://vciy.com/vex",
		"https://vciy.com/trust",
		"https://vciy.com/compare/trivy-grype-scanner-noise-vs-vesper",
		"https://app.vciy.com/",
	}
	for _, f := range []string{"README.md", "client.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		s := string(b)
		for _, u := range wantURLs {
			if !strings.Contains(s, u) {
				t.Errorf("%s missing canonical URL %s", f, u)
			}
		}
		for _, bad := range []string{"\u2014", "\u2013", "&mdash;", "&#8212;", " -- ", "vciy-2026-0007"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains forbidden token %q", f, bad)
			}
		}
	}
}
