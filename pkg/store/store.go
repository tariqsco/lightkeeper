/*
 * File: pkg/store/store.go
 * Author: Tariq Scott
 * Description: JSON file persistence for scan state and history. One
 *              file, atomic writes, no database to operate for a tool
 *              that scans once a day.
 */

package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/alert"
)

// MaxHistory bounds the scan history kept in the state file. At one
// record per endpoint per scan, 1000 records is months of daily scans
// for a small fleet; older records roll off.
const MaxHistory = 1000

// Record is one endpoint's result in one scan, kept for history.
type Record struct {
	Time     time.Time `json:"time"`
	Endpoint string    `json:"endpoint"`
	Level    string    `json:"level"`
	NotAfter string    `json:"notAfter,omitempty"`
	Error    string    `json:"error,omitempty"`
	Notified bool      `json:"notified,omitempty"`
}

// Store is the persisted state: latest known state per endpoint (for
// alert dedupe) plus the scan history.
type Store struct {
	Endpoints map[string]alert.State `json:"endpoints"`
	History   []Record               `json:"history,omitempty"`

	path string
}

// Load reads the store at path. A missing file is a fresh store, not
// an error: first run should just work. A corrupt file is an error,
// because silently resetting dedupe state would re-alert everything.
func Load(path string) (*Store, error) {
	s := &Store{
		Endpoints: make(map[string]alert.State),
		path:      path,
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read state file: %w", err)
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("parse state file %s: %w", path, err)
	}
	if s.Endpoints == nil {
		s.Endpoints = make(map[string]alert.State)
	}
	s.path = path
	return s, nil
}

// Append adds a history record, rolling off the oldest past MaxHistory.
func (s *Store) Append(record Record) {
	s.History = append(s.History, record)
	if len(s.History) > MaxHistory {
		s.History = s.History[len(s.History)-MaxHistory:]
	}
}

// Save writes the store atomically: write to a temp file in the same
// directory, then rename over the original. A crash mid-write leaves
// the previous state intact instead of a truncated file.
func (s *Store) Save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".lightkeeper-state-*")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("write state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write state file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace state file: %w", err)
	}
	return nil
}
