package store

import (
	"database/sql"
	"fmt"
	"sort"
	"time"

	"github.com/route66traffic66-star/logbell/internal/rules"
)

// Source silence notes are opt-in only and off by default: nothing is
// monitored until an operator picks a fixed threshold for a source in the UI.
// There is no automatic rhythm learning and no built-in default threshold.
// When a chosen threshold passes with no sign of life, one record is kept
// in the console (and one more on recovery). It is an ordinary info record that is not
// pushed, unless the operator asked to be notified about that source: then it is a warning like any other alert.
// State lives in one small table (one row per source); the source list itself aggregates from the logs table, with no separate write path maintained.

const silenceSchema = `
CREATE TABLE IF NOT EXISTS source_state (
	source        TEXT PRIMARY KEY,
	threshold_min INTEGER NOT NULL DEFAULT 0, -- 0 or -1 = off (default), >0 = fixed minutes chosen by the operator
	alerted_at    INTEGER NOT NULL DEFAULT 0,
	notify        INTEGER NOT NULL DEFAULT 0  -- 1 = push it
);
`

const (
	silenceWindowDay = 24 * time.Hour
	// maxSources limits the list shown on the page. The silence check does not go by this list:
	// it is sorted by the last log, so the silent ones would be the first to fall off its end.
	maxSources = 2000

	maxThresholdMin = 7 * 24 * 60
)

type SourceInfo struct {
	Source       string    `json:"source"`
	Host         string    `json:"host,omitempty"`
	Count24h     int64     `json:"count_24h"`
	LastSeen     time.Time `json:"last_seen"`
	ThresholdMin int       `json:"threshold_min"` // 0 or -1 off (default) / >0 fixed minutes chosen by the operator
	Notify       bool      `json:"notify"`        // push a notification when it falls silent, not only a record in the console
	EffectiveMin int       `json:"effective_min"` // effective threshold (minutes); 0 means not monitored
	Silent       bool      `json:"silent"`
}

// Sources lists sources seen in the last 7 days with their silence state.
func (s *Store) Sources(now time.Time) []SourceInfo {
	type agg struct {
		count24 int64
		last    int64
		host    string
		hostAt  int64
	}
	c24 := now.Add(-silenceWindowDay).UnixMilli()
	by := map[string]*agg{}
	for _, sh := range s.shardsFor(now.AddDate(0, 0, -7).UnixMilli(), 0, 0) {
		release, ok := sh.hold()
		if !ok {
			continue
		}
		// One step through the (source, ts) index per source, instead of reading a week of logs to group them.
		rows, err := sh.db.Query(`
			WITH RECURSIVE src(name) AS (
				SELECT MIN(source) FROM logs
				UNION ALL
				SELECT (SELECT MIN(source) FROM logs WHERE source > name) FROM src WHERE name IS NOT NULL
			), seen AS (
				SELECT name, (SELECT ts FROM logs WHERE source=name AND input<>'snmp' ORDER BY ts DESC LIMIT 1) AS last FROM src WHERE name IS NOT NULL
			)
			SELECT name,
				(SELECT host FROM logs WHERE source=name AND host<>'' AND input<>'snmp' ORDER BY ts DESC LIMIT 1),
				(SELECT ts FROM logs WHERE source=name AND host<>'' AND input<>'snmp' ORDER BY ts DESC LIMIT 1),
				(SELECT COUNT(*) FROM logs WHERE source=name AND ts>=?),
				last
			FROM seen WHERE last>=?`,
			c24, now.AddDate(0, 0, -7).UnixMilli())
		if err != nil {
			release()
			s.note("count log sources", err)
			return nil
		}
		for rows.Next() {
			var src string
			var host *string
			var hostAt *int64
			var cnt, last int64
			if err := rows.Scan(&src, &host, &hostAt, &cnt, &last); err != nil {
				s.note("count log sources", err)
				continue
			}
			a := by[src]
			if a == nil {
				a = &agg{}
				by[src] = a
			}
			a.count24 += cnt
			if last > a.last {
				a.last = last
			}
			if host != nil && hostAt != nil && *hostAt >= a.hostAt {
				a.host, a.hostAt = *host, *hostAt
			}
		}
		s.note("count log sources", rows.Err())
		rows.Close()
		release()
	}
	out := []SourceInfo{} // an empty list, not null, when no source sent anything in the window
	for src, a := range by {
		var th int
		var alerted int64
		var notify bool
		s.scanNote("read source silence state", s.db.QueryRow(`SELECT threshold_min, alerted_at, notify FROM source_state WHERE source=?`, src), &th, &alerted, &notify)
		info := SourceInfo{Source: src, Host: a.host, Count24h: a.count24, LastSeen: time.UnixMilli(a.last), ThresholdMin: th, Notify: notify}
		info.EffectiveMin = effectiveThreshold(th)
		info.Silent = alerted > 0 && info.EffectiveMin > 0
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeen.After(out[j].LastSeen) || out[i].LastSeen.Equal(out[j].LastSeen) && out[i].Source < out[j].Source
	})
	if len(out) > maxSources {
		out = out[:maxSources]
	}
	return out
}

// effectiveThreshold is the operator-chosen threshold in minutes; 0 means
// not monitored. There is no automatic mode: 0 and -1 both mean off.
func effectiveThreshold(thresholdMin int) int {
	if thresholdMin > 0 {
		return thresholdMin
	}
	return 0
}

// SetSourceThreshold sets a source silence threshold: 0 or -1 off (the
// default), >0 fixed minutes chosen by the operator to opt in. notify says whether to push it; nil leaves that as it is.
func (s *Store) SetSourceThreshold(source string, minutes int, notify *bool) error {
	if source == "" || minutes < -1 || minutes > maxThresholdMin {
		return fmt.Errorf("threshold_min must be 0 or -1 (off, default) or 1..10080 minutes (enabled manually)")
	}
	if _, err := s.db.Exec(`INSERT INTO source_state(source,threshold_min,notify) VALUES(?1,?2,COALESCE(?3,0))
		ON CONFLICT(source) DO UPDATE SET threshold_min=excluded.threshold_min, notify=COALESCE(?3,notify)`, source, minutes, notify); err != nil {
		return err
	}
	if minutes <= 0 {
		// No longer watched: an open silence incident about it would otherwise
		// stay firing for ever (nothing reports its end, and quiet-closing does
		// not take this source), or be told after a maintenance window.
		s.EndUnwatched("Source silent", source, time.Now())
	}
	return nil
}

// SilenceSetting is what an operator chose for one source, as a backup holds it.
type SilenceSetting struct {
	Source       string `json:"source"`
	ThresholdMin int    `json:"threshold_min"`
	Notify       bool   `json:"notify"`
}

// SilenceSettings lists the sources whose silence is watched, also those that have been silent for longer than the page shows.
func (s *Store) SilenceSettings() ([]SilenceSetting, error) {
	rows, err := s.db.Query(`SELECT source, threshold_min, notify FROM source_state WHERE threshold_min > 0 ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // read-only
	out := []SilenceSetting{}
	for rows.Next() {
		var x SilenceSetting
		if err := rows.Scan(&x.Source, &x.ThresholdMin, &x.Notify); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// CheckSilenceSettings says what is wrong with settings that did not come from the page.
func CheckSilenceSettings(list []SilenceSetting) error {
	for _, x := range list {
		if x.Source == "" || x.ThresholdMin < 1 || x.ThresholdMin > maxThresholdMin {
			return fmt.Errorf("silence of source %q: threshold_min must be 1..%d minutes", x.Source, maxThresholdMin)
		}
	}
	return nil
}

// RestoreSilenceSettings puts the settings of a backup in the place of the present ones; nil leaves those alone.
func (s *Store) RestoreSilenceSettings(list []SilenceSetting, now time.Time) error {
	if list == nil {
		return nil
	}
	if err := CheckSilenceSettings(list); err != nil {
		return err
	}
	before, err := s.SilenceSettings()
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	if err := s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE source_state SET threshold_min=0, notify=0`); err != nil {
			return err
		}
		for _, x := range list {
			kept[x.Source] = true
			if _, err := tx.Exec(`INSERT INTO source_state(source,threshold_min,notify) VALUES(?1,?2,?3)
				ON CONFLICT(source) DO UPDATE SET threshold_min=excluded.threshold_min, notify=excluded.notify`, x.Source, x.ThresholdMin, x.Notify); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, x := range before {
		if !kept[x.Source] {
			s.EndUnwatched("Source silent", x.Source, now) // as when it is switched off on the page
		}
	}
	return nil
}

// silenceNotify says whether this source's silence is still set to be pushed.
func (s *Store) silenceNotify(source string) bool {
	var threshold int
	var notify bool
	s.scanNote("read source silence state", s.db.QueryRow(
		`SELECT threshold_min, notify FROM source_state WHERE source=?`, source), &threshold, &notify)
	return threshold > 0 && notify
}

// SilenceCheck runs one silence/recovery check for sources an operator
// opted in, returning ordinary info records to keep (silence noted once per
// source, recovery once). Sources that were never opted in produce nothing,
// and a stale alerted marker left by an older version is cleared silently.
func (s *Store) SilenceCheck(now time.Time) []rules.Alert {
	type state struct {
		SourceInfo
		alerted int64
	}
	rows, err := s.db.Query(`SELECT source, threshold_min, alerted_at, notify FROM source_state WHERE threshold_min > 0 OR alerted_at > 0 ORDER BY source`)
	if err != nil {
		s.note("read source silence state", err)
		return nil
	}
	var watched []state
	for rows.Next() {
		var src state
		s.note("read source silence state", rows.Scan(&src.Source, &src.ThresholdMin, &src.alerted, &src.Notify))
		watched = append(watched, src)
	}
	s.note("read source silence state", rows.Err())
	_ = rows.Close() // read-only
	var out []rules.Alert
	for _, src := range watched {
		src.EffectiveMin = effectiveThreshold(src.ThresholdMin)
		if src.EffectiveMin == 0 {
			s.execNote("clear source silence mark", `UPDATE source_state SET alerted_at=0 WHERE source=?`, src.Source)
			if src.alerted > 0 {
				s.EndUnwatched("Source silent", src.Source, now)
			}
			continue
		}
		if !s.lastSeen(&src.SourceInfo) {
			continue // no log of it is left
		}
		alert := rules.Alert{Time: now, Rule: "Source silent", Key: src.Source, Count: 1, Window: "-",
			Level: "info", Severity: "info", Source: "silence", NoNotify: !src.Notify, Host: src.Host, Addr: src.Source}
		if src.Notify {
			alert.Level, alert.Severity = "warning", "warning"
		}
		silentFor := now.Sub(src.LastSeen)
		if listening := now.Sub(s.Listening); !s.Listening.IsZero() && src.alerted == 0 && listening < time.Duration(src.EffectiveMin)*time.Minute {
			continue // Logbell itself was not there to hear it
		}
		switch {
		case src.alerted > 0 && src.LastSeen.UnixMilli() > src.alerted:
			s.execNote("clear source silence mark", `UPDATE source_state SET alerted_at=0 WHERE source=?`, src.Source)
			alert.Recovered = true
			alert.Message = fmt.Sprintf("source %s is sending logs again", displaySource(src.SourceInfo))
			alert.Text = alert.Message + " (received after the last silence notice)"
			if alert.Lasted = s.silence(src.Source, src.alerted); alert.Lasted > 0 {
				alert.Text = fmt.Sprintf("%s (after %s of silence)", alert.Message, alert.Lasted)
			}
		case src.alerted == 0 && silentFor > time.Duration(src.EffectiveMin)*time.Minute:
			s.execNote("write source silence mark", `UPDATE source_state SET alerted_at=? WHERE source=?`, now.UnixMilli(), src.Source)
			for _, sh := range s.shardsFor(now.Add(-silenceWindowDay).UnixMilli(), 0, 0) {
				release, ok := sh.hold()
				if !ok {
					continue
				}
				var n int64
				s.scanNote("count log sources", sh.db.QueryRow(`SELECT COUNT(*) FROM logs WHERE source=? AND ts>=?`, src.Source, now.Add(-silenceWindowDay).UnixMilli()), &n)
				release()
				src.Count24h += n
			}
			alert.Message = fmt.Sprintf("source %s has sent no log for %s", displaySource(src.SourceInfo), silentFor.Round(time.Minute))
			alert.Text = fmt.Sprintf("%s (%d entries in the last 24 hours, manual silence threshold %d minutes)", alert.Message, src.Count24h, src.EffectiveMin)
		default:
			continue
		}
		out = append(out, alert)
	}
	return out
}

// silence measures how long a source sent nothing around a moment in that silence; 0 when no log from before it is left.
func (s *Store) silence(source string, during int64) time.Duration {
	var before, after int64
	for _, sh := range s.shardsFor(0, 0, 0) { // newest first
		release, ok := sh.hold()
		if !ok {
			continue
		}
		var last, first int64
		s.scanNote("measure the silence of a source", sh.db.QueryRow(`SELECT
			COALESCE((SELECT MAX(ts) FROM logs WHERE source=?1 AND ts<=?2 AND input<>'snmp'), 0),
			COALESCE((SELECT MIN(ts) FROM logs WHERE source=?1 AND ts>?2 AND input<>'snmp'), 0)`, source, during), &last, &first)
		release()
		if first > 0 {
			after = first
		}
		if before = last; before > 0 {
			break
		}
	}
	if before == 0 || after == 0 {
		return 0
	}
	return (time.Duration(after-before) * time.Millisecond).Round(time.Second)
}

// lastSeen fills in when a source sent its last log, and its name. What the port monitor wrote about
// a device (syslog.InputSNMP) does not count: the device can be silent all the same.
func (s *Store) lastSeen(src *SourceInfo) bool {
	for _, sh := range s.shardsFor(0, 0, 0) { // newest first
		release, ok := sh.hold()
		if !ok {
			continue
		}
		var last int64
		s.scanNote("read the last log of a source", sh.db.QueryRow(`SELECT ts, COALESCE((SELECT host FROM logs WHERE source=l.source AND host<>'' AND input<>'snmp' ORDER BY ts DESC LIMIT 1), '')
			FROM logs l WHERE source=? AND input<>'snmp' ORDER BY ts DESC LIMIT 1`, src.Source), &last, &src.Host)
		release()
		if last > 0 {
			src.LastSeen = time.UnixMilli(last)
			return true
		}
	}
	return false
}

func displaySource(src SourceInfo) string {
	if src.Host != "" && src.Host != src.Source {
		return src.Host + " (" + src.Source + ")"
	}
	return src.Source
}
