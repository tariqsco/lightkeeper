package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/alert"
)

func TestLoadMissingFileIsFreshStore(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Endpoints) != 0 {
		t.Errorf("fresh store has %d endpoints, want 0", len(s.Endpoints))
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Endpoints["api.example.com:443"] = alert.State{
		Endpoint:     "api.example.com:443",
		SerialNumber: "aa",
		Level:        "WARN-30D",
		AlertedLevel: "WARN-30D",
		LastSeen:     time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC),
	}
	s.Append(Record{Time: time.Now(), Endpoint: "api.example.com:443", Level: "WARN-30D", Notified: true})
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := loaded.Endpoints["api.example.com:443"]
	if got.AlertedLevel != "WARN-30D" || got.SerialNumber != "aa" {
		t.Errorf("round trip lost state: %+v", got)
	}
	if len(loaded.History) != 1 || !loaded.History[0].Notified {
		t.Errorf("round trip lost history: %+v", loaded.History)
	}
	// No temp files left behind after an atomic save.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("state dir has %d files, want just state.json", len(entries))
	}
}

func TestLoadCorruptFileErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load of corrupt file succeeded; silently resetting dedupe state would re-alert everything")
	}
}

func TestHistoryRollsOff(t *testing.T) {
	s := &Store{Endpoints: map[string]alert.State{}}
	for i := 0; i < MaxHistory+10; i++ {
		s.Append(Record{Endpoint: "a.example.com", Level: "OK"})
	}
	if len(s.History) != MaxHistory {
		t.Errorf("history len = %d, want %d", len(s.History), MaxHistory)
	}
}
