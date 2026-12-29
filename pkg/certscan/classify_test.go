package certscan

import (
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour

	tests := []struct {
		name      string
		remaining time.Duration
		want      Level
	}{
		{"a year left", 365 * day, LevelOK},
		{"just outside 30 days", 30*day + time.Second, LevelOK},
		{"exactly 30 days", 30 * day, LevelWarn30},
		{"20 days", 20 * day, LevelWarn30},
		{"exactly 14 days", 14 * day, LevelWarn14},
		{"a week", 7 * day, LevelWarn14},
		{"exactly 3 days", 3 * day, LevelAlert3d},
		{"2 days", 2 * day, LevelAlert3d},
		{"exactly 1 day", day, LevelPage1d},
		{"18 hours", 18 * time.Hour, LevelPage1d},
		{"exactly 12 hours", 12 * time.Hour, LevelPage12h},
		{"6 hours", 6 * time.Hour, LevelPage12h},
		{"exactly 1 hour", time.Hour, LevelPage1h},
		{"5 minutes", 5 * time.Minute, LevelPage1h},
		{"expiring right now", 0, LevelExpired},
		{"expired an hour ago", -time.Hour, LevelExpired},
		{"expired last year", -365 * day, LevelExpired},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Classify(now, now.Add(tt.remaining))
			if got != tt.want {
				t.Errorf("Classify with %v remaining = %v, want %v", tt.remaining, got, tt.want)
			}
		})
	}
}

func TestLevelOrdering(t *testing.T) {
	// Callers compare levels directly (level >= LevelPage1d pages), so
	// the declaration order is part of the contract.
	if !(LevelOK < LevelWarn30 && LevelWarn30 < LevelWarn14 &&
		LevelWarn14 < LevelAlert3d && LevelAlert3d < LevelPage1d &&
		LevelPage1d < LevelPage12h && LevelPage12h < LevelPage1h &&
		LevelPage1h < LevelExpired) {
		t.Fatal("levels are not in increasing urgency order")
	}
}
