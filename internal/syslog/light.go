package syslog

// Some logs are shown as the lightest entries, in a paler colour, whatever severity the device gave them:
//   - recovery: "alarm cleared", "recovers", "returned to normal": the trouble is over;
//   - config:   configuration operations and their failures ("Failed to create shortcut", "Deleted URL item",
//     "-Slot=2; Failed to enable local proxy ARP"): something an operator did, not a fault in the network;
//   - unverified: the log matched an event that has no vendor sample or real device log behind it yet.
// The stored severity stays as it was, but events and rules that go by severity alone leave these logs out, see Minor.
// So what the device calls critical or worse is never "config": "failed to set clock source, system halted" with
// severity emergency is no operator's mistake.
//
// A calm word must not swallow a fault that is still there. "alarm not cleared", "can't be restored", "auto-recovery
// failed" and "cache cleared, cpu usage high" all carry a recovery word and a live fault; the
// first three say the recovery did not happen, the last clears something that was never an alarm.
// reNotCalm names those, and wins over reRecovery wherever the two are consulted.

var reNotCalm = rx(`(\b(not|never|no longer|failed to|unable to|cannot|can not)|n['’]t) (be |been |yet )*(clear(ed)?|recover(ed|y)?|restor(ed|e)?|resum(ed|e)?)\b|` +
	`\b(recovery|restoration) (failed|failure|in progress|timed out|is being made)\b|` +
	`\brestored (to )?(the )?factory\b|` +
	`\b(cache|counter|counters|statistics|stats|log|logs|history) (was |were |is )?(cleared|reset)\b|` +
	`\b(still|remains?|continues? to be) (down|failed|failing|high|overloaded|unreachable)\b`)

// The verb-and-object form stands on its own, wherever in the line it sits. It used to be anchored
// to the second word of the recognition text, which is module + mnemonic + body: a vendor header
// of exactly two words made it match, and the same sentence without one did not.
var reConfigOp = rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue|clear|undo|restore|refresh)|` +
	`(^|[^a-z0-9])(deleted|added|created|modified|configured|cleared) (the )?(url|shortcut|policy|context|gateway|user|item|list|entry|rule|configuration)\b`)

// calm reports whether the line says the trouble is over, as opposed to merely holding a calm word.
func (r *recognition) calm() bool {
	return r.over || r.event == "" && r.has(reRecovery) && !r.has(reNotCalm)
}

// severe is the severity "critical". Emergency and alert are below it.
const severe = 2

func (m *Message) lightReason(r *recognition) string {
	if r.calm() {
		return "recovery"
	}
	if m.Severity > severe && r.has(reConfigOp) && !r.has(reNotCalm) {
		return "config"
	}
	for _, id := range m.Events {
		if e := catalogByID[id]; e != nil && e.Unverified {
			return "unverified"
		}
	}
	return ""
}

// Minor reports whether rules and events that go by severity alone leave this log out. An unverified event says that
// Logbell is not sure what the log is about, which takes nothing from what the device says of its severity.
func (m *Message) Minor() bool {
	return m.Light != "" && (m.Light != "unverified" || m.Severity > severe)
}

// SetLight recomputes Light for a log read back from storage (it is not stored).
func (m *Message) SetLight() { m.Light = m.lightReason(m.recognize()) }
