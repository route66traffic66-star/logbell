package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/route66traffic66-star/logbell/internal/rules"
)

const absentSchema = `
CREATE TABLE IF NOT EXISTS absent_state (
	rule  TEXT NOT NULL,
	key   TEXT NOT NULL,
	last  INTEGER NOT NULL, -- when the log came last
	pause INTEGER NOT NULL, -- for how long since then Logbell was not running
	fired INTEGER NOT NULL,
	host  TEXT NOT NULL,
	addr  TEXT NOT NULL,
	line  TEXT NOT NULL,
	PRIMARY KEY (rule, key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS program_state (name TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
`

// SaveAbsent stores what changed about the rules that wait for a log, and that Logbell is running now.
func (s *Store) SaveAbsent(changed []rules.AbsentState, now time.Time) {
	s.note("save the rules that wait for a log", s.inTx(func(tx *sql.Tx) error {
		for _, a := range changed {
			var err error
			if a.Last.IsZero() {
				_, err = tx.Exec(`DELETE FROM absent_state WHERE rule = ? AND key = ?`, a.Rule, a.Key)
			} else {
				_, err = tx.Exec(`INSERT OR REPLACE INTO absent_state(rule, key, last, pause, fired, host, addr, line) VALUES(?,?,?,?,?,?,?,?)`,
					a.Rule, a.Key, ms(a.Last), a.Pause.Milliseconds(), a.Fired, a.Host, a.Addr, a.Line)
			}
			if err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT OR REPLACE INTO program_state(name, value) VALUES('running', ?)`, ms(now))
		return err
	}))
}

// LoadAbsent returns what SaveAbsent stored, and for how long Logbell has not been running.
func (s *Store) LoadAbsent(now time.Time) (states []rules.AbsentState, down time.Duration, err error) {
	var last int64
	if err := s.db.QueryRow(`SELECT value FROM program_state WHERE name = 'running'`).Scan(&last); err == nil {
		down = max(0, now.Sub(unms(last)))
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT rule, key, last, pause, fired, host, addr, line FROM absent_state`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var a rules.AbsentState
		var last, pause int64
		if err := rows.Scan(&a.Rule, &a.Key, &last, &pause, &a.Fired, &a.Host, &a.Addr, &a.Line); err != nil {
			return nil, 0, err
		}
		a.Last, a.Pause = unms(last), time.Duration(pause)*time.Millisecond
		states = append(states, a)
	}
	return states, down, rows.Err()
}
