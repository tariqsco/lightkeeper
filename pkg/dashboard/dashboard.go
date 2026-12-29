/*
 * File: pkg/dashboard/dashboard.go
 * Author: Tariq Scott
 * Description: Read-only ops dashboard over the persisted scan state.
 *              The state file is re-read on every request, so the
 *              dashboard can run in the same process as -watch or
 *              standalone against a state file another process writes.
 */

package dashboard

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
	"github.com/tariqsco/lightkeeper/pkg/store"
)

//go:embed static
var staticFS embed.FS

// Handler serves the dashboard UI and its JSON API, reading state
// from statePath on each request.
func Handler(statePath string) http.Handler {
	mux := http.NewServeMux()
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err) // embedded path is fixed at compile time
	}
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		handleStatus(w, statePath)
	})
	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, r *http.Request) {
		handleHistory(w, r, statePath)
	})
	return mux
}

type endpointStatus struct {
	Endpoint          string    `json:"endpoint"`
	Owner             string    `json:"owner,omitempty"`
	Level             string    `json:"level"`
	NotAfter          time.Time `json:"notAfter,omitempty"`
	RemainingSeconds  int64     `json:"remainingSeconds,omitempty"`
	LastSeen          time.Time `json:"lastSeen"`
	ConsecutiveErrors int       `json:"consecutiveErrors,omitempty"`
	LastError         string    `json:"lastError,omitempty"`
}

type statusResponse struct {
	GeneratedAt time.Time        `json:"generatedAt"`
	Counts      map[string]int   `json:"counts"`
	Endpoints   []endpointStatus `json:"endpoints"`
}

// handleStatus serves current per-endpoint state, worst first: the
// top of the list is what pages tonight.
func handleStatus(w http.ResponseWriter, statePath string) {
	st, err := store.Load(statePath)
	if err != nil {
		writeError(w, err)
		return
	}
	now := time.Now()
	resp := statusResponse{
		GeneratedAt: now,
		Counts:      map[string]int{},
		Endpoints:   []endpointStatus{},
	}
	for _, state := range st.Endpoints {
		level := state.Level
		if state.ConsecutiveErrors > 0 {
			level = "ERROR"
		}
		if level == "" {
			level = "UNKNOWN"
		}
		resp.Counts[level]++
		row := endpointStatus{
			Endpoint:          state.Endpoint,
			Owner:             state.Owner,
			Level:             level,
			NotAfter:          state.NotAfter,
			LastSeen:          state.LastSeen,
			ConsecutiveErrors: state.ConsecutiveErrors,
			LastError:         state.LastError,
		}
		if !state.NotAfter.IsZero() {
			row.RemainingSeconds = int64(state.NotAfter.Sub(now).Seconds())
		}
		resp.Endpoints = append(resp.Endpoints, row)
	}
	sort.Slice(resp.Endpoints, func(i, j int) bool {
		a, b := resp.Endpoints[i], resp.Endpoints[j]
		if severity(a.Level) != severity(b.Level) {
			return severity(a.Level) > severity(b.Level)
		}
		return a.NotAfter.Before(b.NotAfter)
	})
	writeJSON(w, resp)
}

// severity ranks levels for sorting. ERROR sits above WARN but below
// page levels: a scan failure might hide anything, but a known
// page-level expiry is a certainty.
func severity(level string) int {
	if level == "ERROR" {
		return int(certscan.LevelAlert3d)
	}
	return int(certscan.ParseLevel(level))
}

// handleHistory serves recent scan records, newest first.
func handleHistory(w http.ResponseWriter, r *http.Request, statePath string) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"limit must be a non-negative integer"}`))
			return
		}
		limit = parsed
	}
	st, err := store.Load(statePath)
	if err != nil {
		writeError(w, err)
		return
	}
	history := st.History
	if history == nil {
		history = []store.Record{}
	}
	// Newest first without mutating the loaded slice order for other
	// readers; the store is re-read per request anyway.
	reversed := make([]store.Record, len(history))
	for i, record := range history {
		reversed[len(history)-1-i] = record
	}
	if len(reversed) > limit {
		reversed = reversed[:limit]
	}
	writeJSON(w, reversed)
}

func writeJSON(w http.ResponseWriter, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	body, _ := json.Marshal(map[string]string{"error": err.Error()})
	_, _ = w.Write(body)
}
