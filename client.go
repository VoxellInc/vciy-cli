// Package vciycli provides a zero-dependency Go client for evaluating repository
// lockfiles and CycloneDX, OpenVEX, or CSAF documents against VCIY's held
// affected version ranges and CISA Known Exploited Vulnerabilities (KEV) list.
//
// Credentials embedded inside URLs in lockfiles are stripped locally before
// transmission to https://app.vciy.com/api/v1/ci/evaluate, and OTLP/HTTP JSON
// metrics (vciy.cves.suppressed and vciy.premise.broken) are returned so CI
// runners can forward gauges directly to their own OpenTelemetry collector.
//
// # Core VCIY Verification, VEX, and Leaderboard Hubs
//
//   - Browser WebCrypto OpenVEX & SHA-256 Receipt Verifier: https://vciy.com/verify
//   - Frontier LLM CVE, CISA KEV & OpenVEX Safety Leaderboard: https://vciy.com/leaderboard
//   - CycloneDX VEX & OpenVEX CISA KEV Gate: https://vciy.com/vex
//   - Institutional Trust & Feed Provenance: https://vciy.com/trust
//   - Trivy & Grype Scanner Noise vs Vesper Triage: https://vciy.com/compare/trivy-grype-scanner-noise-vs-vesper
//   - Cisco KEV Patch Audit & Precedence: https://vciy.com/compare/cisco-kev-patch-audit
//   - Fortinet KEV Patch Triage & Perimeter Evidence: https://vciy.com/compare/fortinet-kev-patch-triage
//   - Cisco, Fortinet & Microsoft Vendor Hubs: https://vciy.com/vendor/cisco, https://vciy.com/vendor/fortinet, https://vciy.com/vendor/microsoft
//   - Weekly CISA KEV Additions & Authority Disagreements: https://vciy.com/kev/this-week, https://vciy.com/disagreements
//   - Interactive VCIY Console & MCP Endpoint: https://app.vciy.com/
package vciycli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// DefaultEndpoint is the production VCIY evaluation origin.
const DefaultEndpoint = "https://app.vciy.com"

// Version is the semantic version of the Go client and CLI.
const Version = "0.2.0"

var urlUserInfoRE = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@"']+)@`)

// StripCredentials removes embedded userinfo or bearer tokens from URLs inside
// lockfile or VEX content before upload.
func StripCredentials(content string) string {
	return urlUserInfoRE.ReplaceAllString(content, "${1}")
}

// FileInput represents one lockfile or VEX file submitted for range evaluation.
type FileInput struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// PipelineContext carries optional CI run metadata when OpenTelemetry gauge
// generation is requested.
type PipelineContext struct {
	Name   string `json:"name"`
	RunID  string `json:"run_id"`
	Ref    string `json:"ref,omitempty"`
	SHA    string `json:"sha,omitempty"`
	RunURL string `json:"run_url,omitempty"`
}

// EvaluateRequest is the JSON payload accepted by POST /api/v1/ci/evaluate.
type EvaluateRequest struct {
	Repo     string           `json:"repo"`
	Files    []FileInput      `json:"files"`
	VEX      []FileInput      `json:"vex,omitempty"`
	Pipeline *PipelineContext `json:"pipeline,omitempty"`
}

// Counts summarizes lockfile placement against published affected version ranges.
type Counts struct {
	Findings  int  `json:"findings"`
	Outside   int  `json:"outside"`
	Unknown   int  `json:"unknown"`
	Inside    int  `json:"inside"`
	KEVInside *int `json:"kev_inside"`
}

// BrokenVEXStatement identifies a VEX not_affected claim that contradicts CISA KEV.
type BrokenVEXStatement struct {
	CVE      string `json:"cve"`
	File     string `json:"file"`
	KEVAdded string `json:"kev_added,omitempty"`
}

// VEXSummary reports OpenVEX, CycloneDX, or CSAF audit findings against CISA KEV.
type VEXSummary struct {
	Statements    int                  `json:"statements"`
	PremiseBroken *int                 `json:"premise_broken"`
	Broken        []BrokenVEXStatement `json:"broken,omitempty"`
}

// ClaimLink holds the 24-hour repository claim link returned on initial runs.
type ClaimLink struct {
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
}

// EvaluateResponse is the structured response from POST /api/v1/ci/evaluate.
type EvaluateResponse struct {
	RecordsAsOf string          `json:"records_as_of"`
	Counts      Counts          `json:"counts"`
	VEX         VEXSummary      `json:"vex"`
	RowsURL     string          `json:"rows_url,omitempty"`
	Claim       *ClaimLink      `json:"claim,omitempty"`
	OTLP        json.RawMessage `json:"otlp,omitempty"`
}

// Client submits lockfile and VEX range checks to VCIY.
type Client struct {
	Endpoint   string
	Token      string
	HTTPClient *http.Client
}

// NewClient constructs a Client pointing at DefaultEndpoint unless overridden.
func NewClient(endpoint, token string) *Client {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		ep = DefaultEndpoint
	}
	return &Client{
		Endpoint:   ep,
		Token:      strings.TrimSpace(token),
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// LoadSanitizedFile reads path from disk and strips URL credentials from its text.
func LoadSanitizedFile(relBase, path string) (FileInput, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return FileInput{}, err
	}
	rel := filepath.Base(path)
	if relBase != "" {
		if r, err := filepath.Rel(relBase, path); err == nil && !strings.HasPrefix(r, "..") {
			rel = filepath.ToSlash(r)
		}
	}
	return FileInput{
		Path:    rel,
		Content: StripCredentials(string(raw)),
	}, nil
}

// Evaluate posts req to /api/v1/ci/evaluate and decodes the range-placement answer.
func (c *Client) Evaluate(ctx context.Context, req EvaluateRequest) (*EvaluateResponse, error) {
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal evaluate request: %w", err)
	}
	url := strings.TrimRight(c.Endpoint, "/") + "/api/v1/ci/evaluate"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "vciy-cli-go/"+Version+" (+https://vciy.com/verify)")
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("post %s: %w", url, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vciy evaluate HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out EvaluateResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode evaluate response: %w", err)
	}
	return &out, nil
}

// KEVGateFailures evaluates fail-closed CISA KEV gate conditions on an
// EvaluateResponse, returning human-readable failure reasons when active KEV
// findings fall inside affected ranges, VEX not_affected claims contradict KEV,
// or the CISA KEV feed was unreadable.
func KEVGateFailures(resp EvaluateResponse) []string {
	var out []string
	if resp.Counts.KEVInside == nil {
		out = append(out, "CISA KEV list could not be read, failing closed")
	} else if *resp.Counts.KEVInside > 0 {
		out = append(out, fmt.Sprintf("%d finding(s) inside affected version ranges are on CISA KEV", *resp.Counts.KEVInside))
	}
	if resp.VEX.PremiseBroken != nil && *resp.VEX.PremiseBroken > 0 {
		out = append(out, fmt.Sprintf("%d VEX not_affected statement(s) contradict active CISA KEV", *resp.VEX.PremiseBroken))
	}
	return out
}

// FormatReport renders a concise multi-line CLI summary matching @vciy/cli output.
func FormatReport(resp EvaluateResponse, failOnKEV bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "vciy · %d findings checked against records as of %s\n", resp.Counts.Findings, resp.RecordsAsOf)
	fmt.Fprintf(&b, "  %d  outside the published affected range\n", resp.Counts.Outside)
	fmt.Fprintf(&b, "  %d  could not be placed against a range\n", resp.Counts.Unknown)
	kevNote := ""
	if resp.Counts.KEVInside != nil && *resp.Counts.KEVInside > 0 {
		kevNote = fmt.Sprintf(" (%d on CISA's KEV list)", *resp.Counts.KEVInside)
	}
	fmt.Fprintf(&b, "  %d  inside the affected range%s\n", resp.Counts.Inside, kevNote)
	if resp.RowsURL != "" {
		fmt.Fprintf(&b, "full rows: %s\n", resp.RowsURL)
	}
	if resp.Claim != nil && resp.Claim.URL != "" {
		fmt.Fprintf(&b, "claim this repository: %s\n", resp.Claim.URL)
	}
	if failOnKEV {
		for _, fail := range KEVGateFailures(resp) {
			fmt.Fprintf(&b, "check fails: %s\n", fail)
		}
	}
	return b.String()
}
