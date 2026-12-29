package alert

import (
	"errors"
	"testing"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func summary(serial string, remaining time.Duration) certscan.CertSummary {
	return certscan.CertSummary{
		Endpoint:     "api.example.com:443",
		SerialNumber: serial,
		NotAfter:     now.Add(remaining),
	}
}

func TestDecide(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name       string
		prev       State
		summary    certscan.CertSummary
		err        error
		wantNotify bool
		wantKind   Kind
	}{
		{
			name:       "first sighting healthy stays quiet",
			summary:    summary("aa", 90*day),
			wantNotify: false,
		},
		{
			name:       "first sighting at warn alerts",
			summary:    summary("aa", 20*day),
			wantNotify: true, wantKind: KindAlert,
		},
		{
			name:       "same rung next day stays quiet",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(19 * day), AlertedLevel: "WARN-30D"},
			summary:    summary("aa", 19*day),
			wantNotify: false,
		},
		{
			name:       "escalation to next rung alerts",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(14 * day), AlertedLevel: "WARN-30D"},
			summary:    summary("aa", 14*day),
			wantNotify: true, wantKind: KindAlert,
		},
		{
			name:       "skipping rungs alerts once at the worst",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(6 * time.Hour), AlertedLevel: "WARN-14D"},
			summary:    summary("aa", 6*time.Hour),
			wantNotify: true, wantKind: KindAlert,
		},
		{
			name:       "renewed cert resolves",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(2 * day), AlertedLevel: "ALERT-3D"},
			summary:    summary("bb", 90*day),
			wantNotify: true, wantKind: KindResolved,
		},
		{
			name:       "renewed cert that is already warn alerts fresh",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(2 * day), AlertedLevel: "ALERT-3D"},
			summary:    summary("bb", 20*day),
			wantNotify: true, wantKind: KindAlert,
		},
		{
			name:       "first scan error alerts",
			err:        errors.New("connection refused"),
			wantNotify: true, wantKind: KindError,
		},
		{
			name:       "repeated scan error stays quiet",
			prev:       State{ConsecutiveErrors: 3},
			err:        errors.New("connection refused"),
			wantNotify: false,
		},
		{
			name:       "scan recovery resolves",
			prev:       State{SerialNumber: "aa", NotAfter: now.Add(90 * day), ConsecutiveErrors: 2},
			summary:    summary("aa", 90*day),
			wantNotify: true, wantKind: KindResolved,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Decide(tt.prev, tt.summary, tt.err, now)
			if got.Notify != tt.wantNotify {
				t.Fatalf("Notify = %v, want %v", got.Notify, tt.wantNotify)
			}
			if tt.wantNotify && got.Kind != tt.wantKind {
				t.Errorf("Kind = %q, want %q", got.Kind, tt.wantKind)
			}
		})
	}
}

func TestDecideErrorPreservesCertState(t *testing.T) {
	prev := State{SerialNumber: "aa", NotAfter: now.Add(19 * 24 * time.Hour), AlertedLevel: "WARN-30D"}
	got := Decide(prev, certscan.CertSummary{}, errors.New("timeout"), now)
	if got.Next.SerialNumber != "aa" || got.Next.AlertedLevel != "WARN-30D" {
		t.Errorf("error scan overwrote cert state: %+v", got.Next)
	}
	// And the scan after the outage must not re-alert the same rung.
	recovered := Decide(got.Next, summary("aa", 19*24*time.Hour), nil, now)
	if recovered.Kind == KindAlert {
		t.Error("re-alerted WARN-30D after an outage; dedupe did not survive")
	}
}
