package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
)

func TestParseEndpoints(t *testing.T) {
	input := `# production
api.example.com        # owned by platform
example.com:8443

   spaced.example.com
# trailing comment only
`
	got, err := parseEndpoints(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "example.com:8443", "spaced.example.com"}
	if len(got) != len(want) {
		t.Fatalf("parseEndpoints = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("endpoint %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCollectEndpointsMergesAndDedupes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "endpoints.txt")
	if err := os.WriteFile(file, []byte("b.example.com\na.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := collectEndpoints([]string{"a.example.com", "c.example.com"}, file)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example.com", "c.example.com", "b.example.com"}
	if len(got) != len(want) {
		t.Fatalf("collectEndpoints = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("endpoint %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestCollectEndpointsMissingFile(t *testing.T) {
	if _, err := collectEndpoints(nil, filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("collectEndpoints with missing file succeeded, want error")
	}
}

func sampleResults(now time.Time) []result {
	return []result{
		{endpoint: "ok.example.com", summary: certscan.CertSummary{
			Endpoint: "ok.example.com:443", Issuer: "CN=Test CA",
			NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		}},
		{endpoint: "expired.example.com", summary: certscan.CertSummary{
			Endpoint: "expired.example.com:443", Issuer: "CN=Test CA",
			NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
		}},
		{endpoint: "down.example.com", err: errors.New("dial: connection refused")},
	}
}

func TestReportJSON(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	code := reportJSON(&buf, sampleResults(now), now)
	if code != 2 {
		t.Errorf("exit code = %d, want 2 (expired cert present)", code)
	}

	var rows []jsonResult
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	// Soonest expiry first, errors last.
	if rows[0].Level != "EXPIRED" || rows[0].RemainingSeconds >= 0 {
		t.Errorf("first row = %+v, want EXPIRED with negative remaining", rows[0])
	}
	if rows[1].Level != "OK" {
		t.Errorf("second row level = %q, want OK", rows[1].Level)
	}
	if rows[2].Level != "ERROR" || rows[2].Error == "" {
		t.Errorf("third row = %+v, want ERROR with message", rows[2])
	}
}

func TestExitCode(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	ok := result{summary: certscan.CertSummary{NotAfter: now.Add(90 * 24 * time.Hour)}}
	warn := result{summary: certscan.CertSummary{NotAfter: now.Add(10 * 24 * time.Hour)}}
	page := result{summary: certscan.CertSummary{NotAfter: now.Add(6 * time.Hour)}}
	down := result{err: errors.New("boom")}

	tests := []struct {
		name    string
		results []result
		want    int
	}{
		{"all healthy", []result{ok}, 0},
		{"warning", []result{ok, warn}, 1},
		{"scan error", []result{ok, down}, 1},
		{"page beats warning", []result{warn, page}, 2},
	}
	for _, tt := range tests {
		if got := exitCode(tt.results, now); got != tt.want {
			t.Errorf("%s: exitCode = %d, want %d", tt.name, got, tt.want)
		}
	}
}

func TestPostWebhook(t *testing.T) {
	var gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
	}))
	defer server.Close()

	if err := postWebhook(server.URL, "[PAGE-1D] api.example.com:443 expires soon"); err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["text"] != "[PAGE-1D] api.example.com:443 expires soon" {
		t.Errorf("webhook payload = %q", gotBody)
	}
}
