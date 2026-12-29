/*
 * File: pkg/alert/alert.go
 * Author: Tariq Scott
 * Description: Alert dedupe. Decide compares the previous scan state of
 *              an endpoint with the current one and reports whether this
 *              scan should notify anyone.
 */

package alert

import (
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
)

// State is what the last scan remembered about one endpoint. It is
// persisted between runs so a daily scan does not re-alert every day
// for the same certificate at the same ladder rung.
type State struct {
	Endpoint string `json:"endpoint"`
	// Owner is the responsible team from the endpoint file, persisted
	// so the dashboard can group by owner without re-reading config.
	Owner string `json:"owner,omitempty"`
	// Cert identity. A renewed certificate has a new serial and expiry,
	// which resets the alerted level: warnings for the old cert say
	// nothing about the new one.
	SerialNumber string    `json:"serialNumber,omitempty"`
	NotAfter     time.Time `json:"notAfter,omitempty"`
	Level        string    `json:"level"`
	// AlertedLevel is the highest ladder rung already notified for
	// this certificate. Only escalation past it alerts again.
	AlertedLevel string    `json:"alertedLevel,omitempty"`
	LastSeen     time.Time `json:"lastSeen"`
	// ConsecutiveErrors counts failed scans in a row. A scan failure
	// alerts once, not once per scan.
	ConsecutiveErrors int    `json:"consecutiveErrors,omitempty"`
	LastError         string `json:"lastError,omitempty"`
}

// Kind classifies a notification.
type Kind string

const (
	KindAlert    Kind = "alert"    // escalated to a new ladder rung
	KindResolved Kind = "resolved" // back to OK, or scanning works again
	KindError    Kind = "error"    // endpoint stopped answering scans
)

// Decision is the outcome of comparing previous and current state.
type Decision struct {
	Notify bool
	Kind   Kind
	// Next is the state to persist after this scan, alerted level
	// updated if this decision notifies.
	Next State
}

// Decide applies the dedupe rules:
//
//   - Escalation alerts: current level is worse than every rung already
//     alerted for this certificate.
//   - Same rung, or improving but not healthy, stays quiet. The team
//     was told; telling them again daily is how alerts get ignored.
//   - Recovery to OK after alerting sends one resolved notice and
//     resets the alerted level.
//   - A renewed certificate (new serial or expiry) resets the alerted
//     level, and if the old cert had alerted, that counts as resolved.
//   - Scan errors alert on the first failure of a streak and resolve
//     when a scan succeeds again. Error state never overwrites the
//     remembered certificate, so dedupe survives an outage.
func Decide(prev State, summary certscan.CertSummary, scanErr error, now time.Time) Decision {
	if scanErr != nil {
		next := prev
		next.LastSeen = now
		next.ConsecutiveErrors++
		next.LastError = scanErr.Error()
		if prev.ConsecutiveErrors == 0 {
			return Decision{Notify: true, Kind: KindError, Next: next}
		}
		return Decision{Next: next}
	}

	level := summary.Level(now)
	renewed := prev.SerialNumber != "" &&
		(prev.SerialNumber != summary.SerialNumber || !prev.NotAfter.Equal(summary.NotAfter))
	wasErroring := prev.ConsecutiveErrors > 0

	next := State{
		Endpoint:     summary.Endpoint,
		SerialNumber: summary.SerialNumber,
		NotAfter:     summary.NotAfter,
		Level:        level.String(),
		LastSeen:     now,
	}
	if !renewed {
		next.AlertedLevel = prev.AlertedLevel
	}

	alerted := parseLevel(next.AlertedLevel)
	switch {
	case level > certscan.LevelOK && level > alerted:
		next.AlertedLevel = level.String()
		return Decision{Notify: true, Kind: KindAlert, Next: next}
	case level == certscan.LevelOK && (alerted > certscan.LevelOK || renewed && parseLevel(prev.AlertedLevel) > certscan.LevelOK):
		next.AlertedLevel = ""
		return Decision{Notify: true, Kind: KindResolved, Next: next}
	case wasErroring:
		return Decision{Notify: true, Kind: KindResolved, Next: next}
	default:
		return Decision{Next: next}
	}
}

func parseLevel(s string) certscan.Level {
	return certscan.ParseLevel(s)
}
