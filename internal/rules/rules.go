// Package rules is the alert rule engine: single-line matching + time-window counting + cooldown.
package rules

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/route66traffic66-star/logbell/internal/kb"
	"github.com/route66traffic66-star/logbell/internal/lru"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// Duration is represented in JSON as a string such as "5m", "30s", or "1h", for easy editing in the web UI.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

// String returns the compact form: 5m, 1h30m, 45s.
func (d Duration) String() string {
	s := time.Duration(d).String()
	if strings.HasSuffix(s, "m0s") {
		s = s[:len(s)-2]
	}
	if strings.HasSuffix(s, "h0m") {
		s = s[:len(s)-2]
	}
	return s
}
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		var n int64 // Accept a plain number (seconds) for compatibility
		if err2 := json.Unmarshal(b, &n); err2 != nil {
			return err
		}
		*d = Duration(time.Duration(n) * time.Second)
		return nil
	}
	if s == "" {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q (examples: 30s, 5m, 1h)", s)
	}
	*d = Duration(v)
	return nil
}

// Rule is one alert rule, edited in the web console. All conditions are ANDed; unset conditions do not participate.
type Rule struct {
	Enabled     bool     `json:"enabled"`
	Mode        string   `json:"mode,omitempty"`     // "" normal alerting / "shadow" shadow mode / "drop" drop outright (not stored, no alert)
	Severity    string   `json:"severity,omitempty"` // critical / warning (default) / info
	Name        string   `json:"name"`
	Match       string   `json:"match,omitempty"`           // Regex matching the raw message (use (?i) for case-insensitive)
	Exclude     string   `json:"exclude,omitempty"`         // Regex; matches are ignored
	Module      string   `json:"module,omitempty"`          // Vendor module, e.g. BGP, IFNET
	Mnemonic    string   `json:"mnemonic,omitempty"`        // Vendor mnemonic, e.g. ADJCHANGE
	MaxSeverity *int     `json:"max_severity,omitempty"`    // Only severity levels <= this value count (0 is most severe)
	Hosts       []string `json:"hosts,omitempty"`           // Restrict to device names or source IPs
	Events      []string `json:"events,omitempty"`          // Events from the event library; matching any one suffices (ANDed with the other conditions)
	Conds       []Cond   `json:"conds,omitempty"`           // Field conditions
	Logic       string   `json:"logic,omitempty"`           // Between field conditions: all (all must hold, default) / any (any may hold)
	Count       int      `json:"count"`                     // Alert only when hits within the window reach count; default 1
	Window      Duration `json:"window"`                    // Counting window, default 5m
	GroupBy     string   `json:"group_by"`                  // host (default) / source / none
	GroupFields []string `json:"group_fields,omitempty"`    // Additionally count separately by these fields, e.g. interface, src_ip
	RatioPct    float64  `json:"ratio_pct,omitempty"`       // When >0, alert by ratio: hits / denominator >= this percentage
	RatioBase   []string `json:"ratio_base,omitempty"`      // Denominator event, e.g. http_any; empty means all logs in the group
	RatioMin    int      `json:"ratio_min,omitempty"`       // Minimum denominator size before judging, to avoid tiny samples
	Cooldown    Duration `json:"cooldown"`                  // Cooldown for the same group; 0 (default) means no silence, every hit notifies
	NotifyUp    bool     `json:"notify_recovery,omitempty"` // Also notify when what went down is back; the console shows it either way
	Absent      Duration `json:"absent,omitempty"`          // >0 means "should have appeared but did not": once a group has been seen, alert once if it does not match again for this long (count, window, cooldown, and ratio are then unused)

	match, exclude *syslog.Pattern
	index          int // 1-based rule number, keeping the position in the configured list
}

// Alert is one fired alert.
type Alert struct {
	Time         time.Time       `json:"time"`
	Rule         string          `json:"rule"`
	Key          string          `json:"key"`           // Group key (device name/IP)
	Count        int             `json:"count"`         // Hits within the window
	New          int             `json:"new,omitempty"` // Hits since the alert before, so that several alerts can be added up; 0 = not known
	Window       string          `json:"window"`
	Level        string          `json:"level"`
	Message      string          `json:"message"`             // The log line that triggered the alert
	Samples      []string        `json:"samples"`             // Original sample lines within the window (at most 5)
	Source       string          `json:"source,omitempty"`    // syslog / traffic
	Text         string          `json:"text,omitempty"`      // Pre-written description (incident-recognition alerts)
	Recovered    bool            `json:"recovered,omitempty"` // Recovery notification
	Lasted       time.Duration   `json:"lasted_ns,omitempty"` // of a recovery: how long it was broken; 0 = not known
	Shadow       bool            `json:"shadow,omitempty"`    // Fired in shadow mode: record only, do not notify
	NoNotify     bool            `json:"no_notify,omitempty"` // Ordinary info record: kept in the console, never pushed to notification channels
	Host         string          `json:"host,omitempty"`      // Device name
	Addr         string          `json:"addr,omitempty"`      // Device address
	Events       []string        `json:"events,omitempty"`    // Event tags of the triggering log line
	Severity     string          `json:"severity,omitempty"`  // Alert severity: critical / warning / info
	Muted        bool            `json:"muted,omitempty"`     // Fired during a maintenance window/mute: recorded, not notified
	AckedBy      string          `json:"acked_by,omitempty"`  // Who acknowledged it (ack): repeat firings during acknowledgement do not notify
	AckNote      string          `json:"ack_comment,omitempty"`
	AckPermanent bool            `json:"ack_permanent,omitempty"` // permanently suppressed until manually cleared; this kind no longer notifies
	AllDevices   bool            `json:"all_devices,omitempty"`   // its rule counts all devices together, so the key names none
	KB           *kb.Hit         `json:"kb,omitempty"`            // matched vendor knowledge base note and official doc link
	Merged       string          `json:"merged,omitempty"`        // Related incident title, marked for grouping
	Details      []string        `json:"details,omitempty"`       // Detail lines (e.g. the ports behind a board-failure judgement)
	RecoveredAt  *time.Time      `json:"recovered_at,omitempty"`  // when the incident this alert belongs to ended; filled in when alerts are read
	Faults       []string        `json:"-"`                       // what went down, see syslog.Message.Down; empty when its return cannot be recognised
	Msg          *syslog.Message `json:"-"`
	StoreID      int64           `json:"-"`                      // its number in the store, once it is kept there
	QuietSince   time.Time       `json:"-"`                      // of a fault that came back within its rule's cooldown: when that began
	QuietUntil   time.Time       `json:"-"`                      // of a fault that came back within its rule's cooldown: when to tell it if it is still there
	WindowRetry  bool            `json:"window_retry,omitempty"` // the telling-after-the-window alert: nobody has been told about this incident yet
}

// Bounds on what one rule may ask of every log line. An expression too large for the one-pass
// set (see rematch) is run by itself on every line, and there was no limit on how many of those
// a rule set could hold: enough of them and reception itself stalls behind the matching.
const (
	maxPatternLen = 8192 // characters in one match, exclude or condition value
	maxConds      = 32   // field conditions in one rule
	maxHeavy      = 8    // expressions too large for the one-pass set, across the whole rule set
)

// heavyCount is how many of the rule's expressions are too large for the one-pass set.
func (r *Rule) heavyCount() int {
	n := 0
	if r.match != nil && r.match.Heavy() {
		n++
	}
	if r.exclude != nil && r.exclude.Heavy() {
		n++
	}
	for i := range r.Conds {
		if r.Conds[i].heavy() {
			n++
		}
	}
	return n
}

func (r *Rule) compile() error {
	if r.Name == "" {
		return fmt.Errorf("a rule lacks a name")
	}
	if len(r.Match) > maxPatternLen || len(r.Exclude) > maxPatternLen {
		return fmt.Errorf("rule %q: a match or exclude expression is over %d characters long; split it into several rules", r.Name, maxPatternLen)
	}
	if len(r.Conds) > maxConds {
		return fmt.Errorf("rule %q has %d field conditions; at most %d are allowed", r.Name, len(r.Conds), maxConds)
	}
	var err error
	if r.Match != "" {
		if r.match, err = syslog.NewPattern(r.Match); err != nil {
			return fmt.Errorf("rule %q has an invalid match: %w", r.Name, err)
		}
	}
	if r.Exclude != "" {
		if r.exclude, err = syslog.NewPattern(r.Exclude); err != nil {
			return fmt.Errorf("rule %q has an invalid exclude: %w", r.Name, err)
		}
	}
	for _, e := range append(append([]string{}, r.Events...), r.RatioBase...) {
		if !syslog.KnownEvent(e) {
			return fmt.Errorf("rule %q names an unknown event: %q", r.Name, e)
		}
	}
	if r.RatioPct < 0 || r.RatioPct > 100 {
		return fmt.Errorf("rule %q: the ratio must be between 0 and 100", r.Name)
	}
	for i := range r.Conds {
		if err := r.Conds[i].compile(); err != nil {
			return fmt.Errorf("rule %q: %v", r.Name, err)
		}
	}
	switch r.Mode {
	case "", "shadow", "drop":
	default:
		return fmt.Errorf("rule %q: mode must be empty (normal), shadow or drop", r.Name)
	}
	switch r.Severity {
	case "":
		r.Severity = "warning"
	case "critical", "warning", "info":
	default:
		return fmt.Errorf("rule %q: severity must be critical, warning or info", r.Name)
	}
	switch r.Logic {
	case "":
		r.Logic = "all"
	case "all", "any":
	default:
		return fmt.Errorf("rule %q: logic must be all or any", r.Name)
	}
	if r.Match == "" && r.Module == "" && r.Mnemonic == "" && r.MaxSeverity == nil && len(r.Conds) == 0 && len(r.Events) == 0 {
		return fmt.Errorf("rule %q needs at least one condition", r.Name)
	}
	if r.Absent != 0 {
		if r.Absent < Duration(5*time.Minute) {
			return fmt.Errorf("rule %q: absent must be at least 5 minutes", r.Name)
		}
		if r.Absent > Duration(7*24*time.Hour) {
			return fmt.Errorf("rule %q: absent must not exceed 7 days", r.Name)
		}
		if r.RatioPct > 0 {
			return fmt.Errorf("rule %q: absent cannot be combined with a ratio alert", r.Name)
		}
	}
	if r.Count <= 0 {
		r.Count = 1
	}
	if r.Window <= 0 {
		r.Window = Duration(5 * time.Minute)
	}
	if r.Cooldown < 0 {
		return fmt.Errorf("rule %q: cooldown must not be negative; 0 disables it", r.Name)
	}
	switch r.GroupBy {
	case "":
		r.GroupBy = "host"
	case "host", "source", "none":
	default:
		return fmt.Errorf("rule %q: group_by must be host, source or none", r.Name)
	}
	if r.MaxSeverity != nil && (*r.MaxSeverity < 0 || *r.MaxSeverity > 7) {
		return fmt.Errorf("rule %q: max_severity must be between 0 and 7", r.Name)
	}
	return nil
}

func (r *Rule) hit(m *line) bool {
	if len(r.Events) > 0 {
		ok := false
		for _, e := range r.Events {
			if m.HasEvent(e) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return r.scope(m.Message) && r.hitRest(m)
}

// scope is the rule's applicability range (device restriction); a ratio rule's denominator must satisfy it too.
func (r *Rule) scope(m *syslog.Message) bool {
	if len(r.Hosts) > 0 {
		for _, h := range r.Hosts {
			if h != "" && (h == m.Host || h == m.Source) { // Blank entries never match (they cannot match logs with no hostname)
				return true
			}
		}
		return false
	}
	return true
}

// baseHit reports whether a log line counts toward a ratio rule's denominator.
func (r *Rule) baseHit(m *syslog.Message) bool {
	if r.RatioPct <= 0 || !r.scope(m) {
		return false
	}
	if len(r.RatioBase) == 0 {
		return true
	}
	for _, e := range r.RatioBase {
		if m.HasEvent(e) {
			return true
		}
	}
	return false
}

func (r *Rule) hitRest(m *line) bool {
	if r.MaxSeverity != nil && (m.Severity > *r.MaxSeverity || m.Minor()) { // minor logs count as the lightest level
		return false
	}
	if r.Module != "" && !strings.EqualFold(r.Module, m.Module) {
		return false
	}
	if r.Mnemonic != "" && !strings.EqualFold(r.Mnemonic, m.Mnemonic) {
		return false
	}
	if m.v != nil && m.v.matchHit != nil {
		if !*m.v.matchHit {
			return false
		}
	} else if r.match != nil && !r.match.MatchFolded(m.Raw, m.fold()) {
		return false
	}
	if m.v != nil && m.v.excludeHit != nil {
		if *m.v.excludeHit {
			return false
		}
	} else if r.exclude != nil && r.exclude.MatchFolded(m.Raw, m.fold()) {
		return false
	}
	if len(r.Conds) == 0 {
		return true
	}
	for i := range r.Conds {
		ok := false
		if m.v != nil {
			if hit, settled := m.v.condHit[i]; settled {
				ok = hit != (r.Conds[i].Op == "nregex")
			} else {
				ok = r.Conds[i].match(m.Message)
			}
		} else {
			ok = r.Conds[i].match(m.Message)
		}
		if r.Logic == "any" && ok {
			return true
		}
		if r.Logic != "any" && !ok {
			return false
		}
	}
	return r.Logic != "any"
}

func (r *Rule) key(m *syslog.Message) string {
	k := m.Source
	switch r.GroupBy {
	case "none":
		k = ""
	case "source":
	default:
		if m.Device != "" {
			k = m.Device
		} else if m.Host != "" {
			k = m.Host
		}
	}
	for _, f := range r.GroupFields {
		v, _ := Field(m, f)
		if v == "" {
			v = "-"
		}
		if k != "" {
			k += " "
		}
		k += v
	}
	if k == "" {
		k = "*"
	}
	return k
}

type state struct {
	last      time.Time     // Most recent hit (absent rules only)
	pause     time.Duration // how long since then Logbell itself was not running (absent rules only)
	changed   bool          // not handed out by AbsentChanges yet
	addr      string
	host      string
	fired     bool  // This absence has already alerted
	base      tally // Denominator for ratio rules
	hits      tally
	samples   []sample
	lastAlert time.Time
	fresh     int // hits since the last alert
}

// Engine is thread-safe and can Load new rules at runtime (hot update).
type Engine struct {
	mu    sync.Mutex
	rules []*Rule           // the enabled ones
	drop  *ruleset          // those of them that drop lines
	watch *ruleset          // the others
	st    map[string]*state // rule name + "\x00" + key
	stLRU *lru.Cache[string, struct{}]
	gone  map[string]struct{} // states of absent rules that were dropped, for AbsentChanges
	// OnMatch is called back when a rule matches a log line (for health counting); may be nil. The callback must be fast and non-blocking.
	OnMatch func(rule string, t time.Time)
}

func NewEngine() *Engine {
	return &Engine{st: map[string]*state{}, stLRU: lru.New[string, struct{}](maxEngineStates),
		drop: newRuleset(nil), watch: newRuleset(nil)}
}

// maxEngineStates caps the per-group state tracked across all rules, so
// spoofed or churning group values cannot grow memory without bound. The
// least recently seen group is dropped first; an absent-rule group dropped
// this way is reported through gone, or its stored copy would resurrect it
// on restart.
const maxEngineStates = 50000

// MaxRules caps the total number of rules. The expressions are looked for together (see ruleset), but every rule still takes some memory and
// time; without a cap, one bulk import or mistake could drag down ingest throughput.
const MaxRules = 1000

// Validate checks rules and fills in defaults (in place) without changing engine state.
func Validate(rs []Rule) error {
	if len(rs) > MaxRules {
		return fmt.Errorf("too many rules: %d, at most %d (every log is matched against every rule, which slows reception). Merge or delete unused rules", len(rs), MaxRules)
	}
	seen := map[string]bool{}
	heavy := 0
	for i := range rs {
		if err := rs[i].compile(); err != nil {
			return err
		}
		if seen[rs[i].Name] {
			return fmt.Errorf("duplicate rule name: %q", rs[i].Name)
		}
		seen[rs[i].Name] = true
		if rs[i].Enabled {
			heavy += rs[i].heavyCount()
		}
	}
	if heavy > maxHeavy {
		return fmt.Errorf("too many oversized expressions: %d, at most %d. An expression that large cannot join the one-pass matching and is run by itself on every log, which slows reception; shorten it (fewer repetitions or alternatives) or disable the rule", heavy, maxHeavy)
	}
	return nil
}

// maxName limits a rule's name: it is repeated in every alert and notification of the rule.
const maxName = 200

// CheckInput is stricter than Validate and only for new rules received via the API (save, import):
// blank hosts entries are rejected -- to restrict devices, write device names or IPs; for no restriction, omit it entirely.
// Not in Validate: if stored legacy data has blank entries, startup must not fail because of them; blank entries simply never match.
func CheckInput(rs []Rule) error {
	for _, r := range rs {
		if strings.TrimSpace(r.Name) == "" {
			return fmt.Errorf("a rule lacks a name")
		}
		if n := utf8.RuneCountInString(r.Name); n > maxName {
			return fmt.Errorf("a rule name is %d characters long; at most %d are allowed", n, maxName)
		}
		for _, h := range r.Hosts {
			if strings.TrimSpace(h) == "" {
				return fmt.Errorf("rule %q has an empty entry in hosts: list device names or IP addresses, or omit the field", r.Name)
			}
		}
	}
	return nil
}

// Load validates and replaces the rule set (loading only enabled rules); on validation failure the old rules stay. Counting state for same-named rules is kept.
func (e *Engine) Load(rs []Rule) error {
	rs = append([]Rule(nil), rs...)
	if err := Validate(rs); err != nil {
		return err
	}
	out := make([]*Rule, 0, len(rs))
	seen := map[string]bool{}
	liveAbsent := map[string]bool{}
	for i := range rs {
		rs[i].index = i + 1
		if rs[i].Enabled {
			out = append(out, &rs[i])
			seen[rs[i].Name] = true
			if rs[i].Absent > 0 && rs[i].Mode != "drop" {
				liveAbsent[rs[i].Name] = true
			}
		}
	}
	var drop, watch []*Rule
	for _, r := range out {
		if r.Mode == "drop" {
			drop = append(drop, r)
		} else {
			watch = append(watch, r)
		}
	}
	dropping, watching := newRuleset(drop), newRuleset(watch)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules, e.drop, e.watch = out, dropping, watching
	for k, s := range e.st {
		name := strings.SplitN(k, "\x00", 2)[0]
		// Absence state belongs to a live absent rule. A rule turned to drop, turned into an
		// ordinary rule or disabled no longer refreshes it, and keeping it meant turning the
		// rule back raised an absence for the whole time it was away.
		if !seen[name] || (!s.last.IsZero() && !liveAbsent[name]) {
			if !s.last.IsZero() {
				e.markGone(k)
			}
			e.deleteState(k)
		}
	}
	return nil
}

// markGone records a dropped absence group for AbsentChanges, once.
func (e *Engine) markGone(id string) {
	if e.gone == nil {
		e.gone = map[string]struct{}{}
	}
	e.gone[id] = struct{}{}
}

// touchState marks a group most recently seen, evicting the least recently
// seen group when the cap is reached. Every insertion into e.st goes
// through here, so the cap also holds for restored absence state.
func (e *Engine) touchState(id string) {
	if e.stLRU == nil {
		e.stLRU = lru.New[string, struct{}](maxEngineStates)
	}
	if evictedKey, _, evicted := e.stLRU.Put(id, struct{}{}); evicted {
		if old := e.st[evictedKey]; old != nil && !old.last.IsZero() {
			e.markGone(evictedKey)
		}
		delete(e.st, evictedKey)
	}
}

// deleteState drops a group from the state map and the eviction order
// together; every removal from e.st goes through here.
func (e *Engine) deleteState(id string) {
	delete(e.st, id)
	if e.stLRU != nil {
		e.stLRU.Delete(id)
	}
}

// Test returns the names of rules a log line would match (match conditions only, no counting, no state change), for the web UI's "try it" feature.
func Test(rs []Rule, m syslog.Message) ([]string, error) {
	ms, err := MatchDetails(rs, m)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, x := range ms {
		out = append(out, x.Rule)
	}
	return out, nil
}

// MatchDetails returns every rule a log line matches, with its 1-based rule
// number and the keywords that matched. Match conditions only: no counting,
// no state change.
func MatchDetails(rs []Rule, m syslog.Message) ([]syslog.RuleMatch, error) {
	rs = append([]Rule(nil), rs...)
	if err := Validate(rs); err != nil {
		return nil, err
	}
	var out []syslog.RuleMatch
	l := &line{Message: &m}
	for i := range rs {
		rs[i].index = i + 1
		if rs[i].hit(l) {
			out = append(out, syslog.RuleMatch{
				Index:    rs[i].index,
				Rule:     rs[i].Name,
				Mode:     rs[i].Mode,
				Disabled: !rs[i].Enabled,
				Severity: rs[i].Severity,
				Keywords: rs[i].matchedKeywords(&m),
			})
		}
	}
	return out, nil
}

// matchedKeywords extracts the fragments of this line that actually matched,
// for highlighting in the detail view.
func (r *Rule) matchedKeywords(m *syslog.Message) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || len([]rune(v)) > 80 {
			return
		}
		low := strings.ToLower(v)
		if seen[low] {
			return
		}
		seen[low] = true
		out = append(out, v)
	}
	// Highlighting must not run an oversized expression a second time on a line it already
	// matched: that doubles exactly the cost the one-pass set could not take.
	if r.match != nil && !r.match.Heavy() {
		for _, s := range r.match.FindAllString(m.Raw, 5) {
			add(s)
		}
	}
	if r.Module != "" && m.Module != "" {
		add(m.Module)
	}
	if r.Mnemonic != "" && m.Mnemonic != "" {
		add(m.Mnemonic)
	}
	for i := range r.Conds {
		c := &r.Conds[i]
		if c.heavy() || !c.match(m) {
			continue
		}
		if c.re != nil && !c.heavy() {
			if v, ok := Field(m, c.Field); ok {
				for _, s := range c.re.FindAllString(v, 3) {
					add(s)
				}
			}
		} else if c.Value != "" && !c.heavy() {
			add(c.Value)
		} else if v, ok := Field(m, c.Field); ok && v != "" {
			add(v)
		}
	}
	if len(r.Events) > 0 {
		rawLow := strings.ToLower(m.Raw)
		for _, evID := range r.Events {
			if !m.HasEvent(evID) {
				continue
			}
			for _, cat := range syslog.Catalog {
				if cat.ID != evID {
					continue
				}
				for _, tok := range strings.FieldsFunc(cat.Keywords, func(ch rune) bool {
					return ch == '/' || ch == ',' || ch == '|' || ch == ';' || ch == '\u3001' || ch == '\uff0c' || ch == '\uff1b'
				}) {
					tok = strings.TrimSpace(tok)
					if len([]rune(tok)) >= 2 && strings.Contains(rawLow, strings.ToLower(tok)) {
						add(tok)
					}
				}
			}
		}
	}
	return out
}

// catchAll reports whether the rule asks for nothing but a severity: it is there for what no other rule knows, and
// one log must not ring twice, once by its name and once by its severity.
//
// The severity can be asked two ways, a level event or max_severity, and an exclude only narrows
// which severe logs it takes; both used to slip past and ring a second time. A ratio or absent
// rule does not ring per log at all, and a shadow rule's record is its own, so none of those is
// a catch-all to be silenced by a named rule.
func (r *Rule) catchAll() bool {
	if r.Match != "" || r.Module != "" || r.Mnemonic != "" || len(r.Conds) > 0 || r.Count > 1 ||
		r.RatioPct > 0 || r.Absent > 0 || r.Mode == "shadow" || r.Mode == "drop" {
		return false
	}
	if slices.ContainsFunc(r.Events, func(id string) bool { return !syslog.LevelEvent(id) }) {
		return false
	}
	return len(r.Events) > 0 || r.MaxSeverity != nil
}

// names reports whether every log the rule matches alerts under the rule's own name, the ones within its cooldown
// aside, which belong to an alert that is already out.
func (r *Rule) names() bool {
	return !r.catchAll() && r.Mode != "shadow" && r.Mode != "drop" && r.Absent == 0 && r.Count <= 1 && r.RatioPct == 0
}

// ShouldDrop reports whether a log line matches any enabled "drop" rule.
func (e *Engine) ShouldDrop(m syslog.Message) bool {
	e.mu.Lock()
	rs := e.drop
	e.mu.Unlock()
	drop := false
	l := &line{Message: &m}
	rs.each(l, func(r *Rule) { drop = drop || r.hit(l) })
	return drop
}

// Process handles one log line and returns the alerts fired (window based on received time).
func (e *Engine) Process(m syslog.Message) []Alert {
	alerts, _ := e.ProcessWithMatches(m)
	return alerts
}

// ProcessWithMatches handles one log line and returns the alerts fired plus,
// for every rule that matched, the match and initial push judgement. A fired
// normal alert starts as "pending"; the caller resolves it to pushed / muted /
// acked / no_channel / suppressed / queued once it knows the delivery outcome.
func (e *Engine) ProcessWithMatches(m syslog.Message) ([]Alert, []syslog.RuleMatch) {
	now := m.Received
	e.mu.Lock()
	rs := e.watch // The rule set is replaced wholesale, never mutated in place, so a snapshot can be matched outside the lock.
	e.mu.Unlock()
	type match struct {
		r         *Rule
		hit, base bool
		keywords  []string // matched fragments, extracted outside the lock with the regex work
	}
	var ms []match
	l := &line{Message: &m}
	rs.each(l, func(r *Rule) { // Regex matching is the expensive part; doing it outside the lock lets receiver goroutines run in parallel.
		if hit, base := r.hit(l), r.baseHit(&m); hit || base {
			if hit && e.OnMatch != nil {
				e.OnMatch(r.Name, m.Received)
			}
			x := match{r: r, hit: hit, base: base}
			if hit {
				x.keywords = r.matchedKeywords(&m)
			}
			ms = append(ms, x)
		}
	})
	if len(ms) == 0 {
		return nil, nil
	}
	reported := "" // the rule that names what happened, when there is one
	for _, x := range ms {
		if x.hit && x.r.names() {
			reported = x.r.Name
			break
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Alert
	var details []syslog.RuleMatch
	for _, x := range ms {
		r, hit, base := x.r, x.hit, x.base
		k := r.key(&m)
		id := r.Name + "\x00" + k
		s := e.st[id]
		if s == nil {
			s = &state{}
			e.st[id] = s
		}
		e.touchState(id)
		cut := now.Add(-time.Duration(r.Window))
		s.hits.prune(cut)
		if r.RatioPct > 0 {
			s.base.prune(cut)
			if base {
				s.base.add(now, time.Duration(r.Window))
			}
		}
		if !hit {
			continue
		}
		rm := syslog.RuleMatch{
			Index:    r.index,
			Rule:     r.Name,
			Mode:     r.Mode,
			Severity: r.Severity,
			Keywords: x.keywords,
		}
		if r.Absent > 0 { // "Should have appeared but did not": record only the most recent hit; CheckAbsent judges the absence.
			s.last, s.pause, s.fired, s.changed, s.addr, s.host = now, 0, false, true, m.Source, m.Host
			s.samples = append(s.samples[:0], sample{now, m.Raw})
			rm.PushStatus = "absent_reset"
			rm.PushDetail = "absence timer reset (no push)"
			rm.Fault = absence(r.Name, k)
			details = append(details, rm)
			continue
		}
		s.hits.add(now, time.Duration(r.Window))
		s.fresh++
		if len(s.samples) >= 5 {
			s.samples = s.samples[1:]
		}
		s.samples = append(s.samples, sample{now, m.Raw})
		if s.hits.n < r.Count {
			rm.PushStatus = "threshold"
			rm.PushDetail = fmt.Sprintf("below the trigger count (%s: %d/%d, not pushed yet)", r.Window, s.hits.n, r.Count)
			details = append(details, rm)
			continue
		}
		if reported != "" && r.catchAll() {
			rm.PushStatus = "suppressed"
			rm.PushDetail = fmt.Sprintf("rule %q reports this log (not pushed twice)", reported)
			details = append(details, rm)
			continue
		}
		// Lines of several devices are handled at the same time, so one can be a little older than the alert before
		// it. Without a cooldown that must not make it look like one that is cooling down.
		if r.Cooldown > 0 && now.Sub(s.lastAlert) < time.Duration(r.Cooldown) {
			rem := (time.Duration(r.Cooldown) - now.Sub(s.lastAlert)).Round(time.Second)
			rm.PushStatus = "cooldown"
			rm.PushDetail = fmt.Sprintf("cooling down (%s left, not pushed again)", rem)
			if r.Count <= 1 && r.RatioPct == 0 {
				rm.Key, rm.QuietSince, rm.QuietUntil = k, s.lastAlert, s.lastAlert.Add(time.Duration(r.Cooldown))
			}
			details = append(details, rm)
			continue
		}
		ratio := 0.0
		if r.RatioPct > 0 {
			if s.base.n < r.RatioMin || s.base.n == 0 {
				rm.PushStatus = "threshold"
				rm.PushDetail = fmt.Sprintf("not enough samples (%d/%d, not pushed yet)", s.base.n, r.RatioMin)
				details = append(details, rm)
				continue
			}
			ratio = float64(s.hits.n) / float64(s.base.n) * 100
			if ratio < r.RatioPct {
				rm.PushStatus = "threshold"
				rm.PushDetail = fmt.Sprintf("below the ratio threshold (%.1f%% < %g%%, not pushed yet)", ratio, r.RatioPct)
				details = append(details, rm)
				continue
			}
		}
		s.lastAlert = now
		msg := m
		a := Alert{Time: now, Rule: r.Name, Key: k, Count: s.hits.n, New: min(s.fresh, s.hits.n), Window: r.Window.String(),
			Level: m.Level, Message: m.Raw, Samples: lines(s.samples, cut), Source: "syslog",
			Host: m.Host, Addr: m.Source, Events: m.Events, Severity: r.Severity, Shadow: r.Mode == "shadow", AllDevices: r.GroupBy == "none", Msg: &msg}
		s.fresh = 0
		if r.Count <= 1 && r.RatioPct == 0 { // what a rate says is not over when one port is back
			a.Faults = m.Down()
		}
		if lib, err := kb.Default(); err == nil {
			if hit, ok := lib.Match(m.Vendor, m.Module, m.Mnemonic, m.Raw); ok {
				a.KB = &hit
			}
		}
		if r.RatioPct > 0 {
			a.Text = fmt.Sprintf("%s: %[3]d of %[4]d entries within %[2]s, %.1[5]f%% (threshold %[6]g%%)\nSample: %[7]s", k, a.Window, s.hits.n, s.base.n, ratio, r.RatioPct, m.Raw)
		}
		if r.Mode == "shadow" {
			rm.PushStatus = "shadow"
			rm.PushDetail = "Shadow mode (the alert is recorded, no notification is pushed)"
		} else {
			rm.PushStatus = "pending"
		}
		details = append(details, rm)
		out = append(out, a)
	}
	return out, details
}

// Told starts the cooldown of a rule again: its incident was announced by something other than a log.
func (e *Engine) Told(rule, key string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.st[rule+"\x00"+key]; s != nil {
		s.lastAlert = now
	}
}

// Notifies reports whether a rule is there, switched on and meant to send notifications. Incidents keep its name trimmed.
func (e *Engine) Notifies(rule string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.ContainsFunc(e.rules, func(r *Rule) bool { return strings.TrimSpace(r.Name) == rule && r.Mode == "" })
}

// CheckAbsent checks "should have appeared but did not" rules: a seen group that has not matched again for longer than absent alerts once; the next hit restarts the timer.
// Called periodically by the caller (every second or minute). AbsentChanges and RestoreAbsent carry the state over a restart.
func (e *Engine) CheckAbsent(now time.Time) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Alert
	for _, r := range e.rules {
		if r.Mode == "drop" || r.Absent <= 0 {
			continue
		}
		for id, s := range e.st {
			name, key, _ := strings.Cut(id, "\x00")
			if name != r.Name || s.fired || s.last.IsZero() || now.Sub(s.last)-s.pause <= time.Duration(r.Absent) {
				continue
			}
			s.fired, s.changed = true, true
			last := ""
			if len(s.samples) > 0 {
				last = s.samples[len(s.samples)-1].raw
			}
			text := fmt.Sprintf("%s: no log about \"%[3]s\" received for more than %[2]s (last at %[4]s)\nLast entry: %[5]s",
				key, absentText(time.Duration(r.Absent)), r.Name, s.last.Format("01-02 15:04"), last)
			out = append(out, Alert{Time: now, Rule: r.Name, Key: key, Count: 0, Window: r.Absent.String(), Level: "warning",
				Source: "syslog", Text: text, Message: text, Samples: lines(s.samples, time.Time{}),
				Host: s.host, Addr: s.addr, Severity: r.Severity, Shadow: r.Mode == "shadow", Faults: []string{absence(r.Name, key)}})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rule+out[i].Key < out[j].Rule+out[j].Key })
	return out
}

// absence identifies a log that failed to appear, in the manner of syslog.Message.Down.
func absence(rule, key string) string { return "log " + rule + "\x00" + key }

// Recovery builds the alert that says a rule's incident is over; ok is false when the rule does not ask for one.
func (e *Engine) Recovery(rule, key, host, addr string, since time.Time, m *syslog.Message) (a Alert, ok bool) {
	e.mu.Lock()
	rs := e.rules
	e.mu.Unlock()
	i := slices.IndexFunc(rs, func(r *Rule) bool { return r.Name == rule })
	if i < 0 || !rs[i].NotifyUp {
		return a, false
	}
	lasted := m.Received.Sub(since).Round(time.Second)
	text := fmt.Sprintf("%s: recovered after %s\n%s", key, lasted, m.Raw)
	return Alert{Time: m.Received, Rule: rule, Key: key, Count: 1, Window: "-", Level: "info", Severity: "info", Source: "syslog",
		Recovered: true, Lasted: lasted, Host: host, Addr: addr, Events: m.Events, Message: m.Raw, Text: text, Samples: []string{m.Raw}, AllDevices: rs[i].GroupBy == "none"}, true
}

func absentText(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return fmt.Sprintf("%d minutes", d/time.Minute)
}

// GC cleans up group state with no hits for a long time, preventing memory growth.
func (e *Engine) GC(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	absent := map[string]time.Duration{}
	keep := map[string]time.Duration{} // how far back a rule looks, when that is more than a day
	for _, r := range e.rules {
		keep[r.Name] = max(keep[r.Name], time.Duration(r.Window), time.Duration(r.Cooldown))
		if r.Absent > 0 && r.Mode != "drop" {
			absent[r.Name] = time.Duration(r.Absent)
		}
	}
	for k, s := range e.st {
		name, _, _ := strings.Cut(k, "\x00")
		if wait, ok := absent[name]; ok {
			// A group still being waited for is the rule's own state and stays. One whose
			// absence was already reported long ago is dead weight: hosts and group values
			// churn, and these used to accumulate for the life of the process. Dropping it
			// is reported through gone, or the stored copy would resurrect it on restart.
			if s.fired && now.Sub(s.last) > max(7*24*time.Hour, 2*wait) {
				e.markGone(k)
				e.deleteState(k)
			}
			continue
		}
		if wait := max(24*time.Hour, keep[name]); s.hits.idle(now, wait) && s.base.idle(now, wait) {
			if !s.last.IsZero() {
				e.markGone(k)
			}
			e.deleteState(k)
		}
	}
}
