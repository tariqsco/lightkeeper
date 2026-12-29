package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/alert"
	"github.com/tariqsco/lightkeeper/pkg/store"
)

func testHandler(t *testing.T) http.Handler {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	st, err := store.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	st.Endpoints["ok.example.com:443"] = alert.State{
		Endpoint: "ok.example.com:443", Owner: "platform", Level: "OK",
		NotAfter: now.Add(90 * 24 * time.Hour), LastSeen: now,
	}
	st.Endpoints["dying.example.com:443"] = alert.State{
		Endpoint: "dying.example.com:443", Owner: "web-team", Level: "PAGE-1D",
		NotAfter: now.Add(20 * time.Hour), LastSeen: now,
	}
	st.Endpoints["down.example.com:443"] = alert.State{
		Endpoint: "down.example.com:443", Level: "WARN-14D",
		NotAfter: now.Add(10 * 24 * time.Hour), LastSeen: now,
		ConsecutiveErrors: 2, LastError: "dial timeout",
	}
	st.Append(store.Record{Time: now.Add(-time.Hour), Endpoint: "ok.example.com:443", Level: "OK"})
	st.Append(store.Record{Time: now, Endpoint: "dying.example.com:443", Level: "PAGE-1D", Notified: true})
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	return Handler(path)
}

func get(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, body: %s", path, rec.Code, rec.Body.String())
	}
	return rec
}

func TestStatusWorstFirst(t *testing.T) {
	rec := get(t, testHandler(t), "/api/status")
	var resp statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Endpoints) != 3 {
		t.Fatalf("got %d endpoints, want 3", len(resp.Endpoints))
	}
	if resp.Endpoints[0].Level != "PAGE-1D" {
		t.Errorf("first endpoint level = %s, want PAGE-1D (worst first)", resp.Endpoints[0].Level)
	}
	if resp.Endpoints[1].Level != "ERROR" {
		t.Errorf("second endpoint level = %s, want ERROR (scan failure outranks its stale WARN)", resp.Endpoints[1].Level)
	}
	if resp.Counts["OK"] != 1 || resp.Counts["PAGE-1D"] != 1 || resp.Counts["ERROR"] != 1 {
		t.Errorf("counts = %v, want one of each", resp.Counts)
	}
	if resp.Endpoints[0].Owner != "web-team" {
		t.Errorf("owner = %q, want web-team", resp.Endpoints[0].Owner)
	}
}

func TestHistoryNewestFirst(t *testing.T) {
	rec := get(t, testHandler(t), "/api/history?limit=1")
	var history []store.Record
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].Level != "PAGE-1D" || !history[0].Notified {
		t.Errorf("history = %+v, want just the newest PAGE-1D record", history)
	}
}

func TestServesUI(t *testing.T) {
	rec := get(t, testHandler(t), "/")
	if rec.Body.Len() == 0 {
		t.Error("dashboard index is empty")
	}
}
