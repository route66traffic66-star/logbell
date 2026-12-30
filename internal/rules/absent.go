package rules

import (
	"strings"
	"time"
)

// AbsentState is what a rule about a missing log knows about one group: when the log came last, and whether its absence
// was reported. It is kept across restarts; without it a log that stopped while Logbell was restarting would never be missed.
type AbsentState struct {
	Rule, Key  string
	Last       time.Time // zero = the rule is gone, forget the group
	Pause      time.Duration
	Fired      bool
	Host, Addr string
	Line       string // the last log
}

// AbsentChanges returns the groups that changed since the last call.
func (e *Engine) AbsentChanges() []AbsentState {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []AbsentState
	for id := range e.gone {
		rule, key, _ := strings.Cut(id, "\x00")
		out = append(out, AbsentState{Rule: rule, Key: key})
	}
	e.gone = nil
	for id, s := range e.st {
		if !s.changed {
			continue
		}
		s.changed = false
		rule, key, _ := strings.Cut(id, "\x00")
		a := AbsentState{Rule: rule, Key: key, Last: s.last, Pause: s.pause, Fired: s.fired, Host: s.host, Addr: s.addr}
		if n := len(s.samples); n > 0 {
			a.Line = s.samples[n-1].raw
		}
		out = append(out, a)
	}
	return out
}

// RestoreAbsent puts back what AbsentChanges handed out before a restart. Logbell heard nothing for the time it was down, so
// that does not count as absence.
func (e *Engine) RestoreAbsent(states []AbsentState, down time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	absent := map[string]bool{}
	for _, r := range e.rules {
		absent[r.Name] = r.Absent > 0 && r.Mode != "drop"
	}
	for _, a := range states {
		id := a.Rule + "\x00" + a.Key
		if !absent[a.Rule] || a.Last.IsZero() {
			e.markGone(id)
			continue
		}
		e.st[id] = &state{last: a.Last, pause: a.Pause + max(0, down), changed: true, fired: a.Fired, host: a.Host, addr: a.Addr, samples: []sample{{a.Last, a.Line}}}
		e.touchState(id) // restored groups count against the same cap as live ones
	}
}
