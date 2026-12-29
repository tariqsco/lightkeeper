/*
 * File: pkg/certscan/classify.go
 * Author: Tariq Scott
 * Description: The alert ladder. Classify maps a certificate's expiry to
 *              the urgency level the owning team should feel about it.
 */

package certscan

import "time"

// Level is one rung of the alert ladder, from healthy to expired.
// The ordering is deliberate: higher means more urgent, so levels can be
// compared directly when deciding whether something pages.
type Level int

const (
	LevelOK      Level = iota // more than 30 days left
	LevelWarn30               // 30 days: first warning to the owning team
	LevelWarn14               // 14 days: second warning
	LevelAlert3d              // 3 days: business-hours alert
	LevelPage1d               // 1 day: page, 24x7
	LevelPage12h              // 12 hours: page, 24x7
	LevelPage1h               // 1 hour: page plus escalation
	LevelExpired              // past NotAfter: the outage already happened
)

func (l Level) String() string {
	switch l {
	case LevelOK:
		return "OK"
	case LevelWarn30:
		return "WARN-30D"
	case LevelWarn14:
		return "WARN-14D"
	case LevelAlert3d:
		return "ALERT-3D"
	case LevelPage1d:
		return "PAGE-1D"
	case LevelPage12h:
		return "PAGE-12H"
	case LevelPage1h:
		return "PAGE-1H"
	case LevelExpired:
		return "EXPIRED"
	default:
		return "UNKNOWN"
	}
}

// Classify reports the ladder level for a certificate expiring at
// notAfter, as of now. It is a pure function of its two arguments so the
// boundary behavior is fully testable without a network or a clock.
//
// Boundaries are inclusive on the urgent side: a cert with exactly 30
// days left is already WARN-30D, because "30 days left" is when the
// first warning is supposed to fire, not the day after.
func Classify(now, notAfter time.Time) Level {
	remaining := notAfter.Sub(now)
	switch {
	case remaining <= 0:
		return LevelExpired
	case remaining <= time.Hour:
		return LevelPage1h
	case remaining <= 12*time.Hour:
		return LevelPage12h
	case remaining <= 24*time.Hour:
		return LevelPage1d
	case remaining <= 3*24*time.Hour:
		return LevelAlert3d
	case remaining <= 14*24*time.Hour:
		return LevelWarn14
	case remaining <= 30*24*time.Hour:
		return LevelWarn30
	default:
		return LevelOK
	}
}

// ParseLevel converts a level's String form back to a Level. Unknown
// strings parse as LevelOK; persisted state only ever holds values
// String produced.
func ParseLevel(s string) Level {
	for level := LevelOK; level <= LevelExpired; level++ {
		if level.String() == s {
			return level
		}
	}
	return LevelOK
}
