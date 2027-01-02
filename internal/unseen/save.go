package unseen

import (
	"database/sql"
	"errors"
	"fmt"
)

// What is learned lives in one table of the main database, which is there only while the watch is on. kind is the number of
// a kind of log, as the signed number SQLite has. minutes counts in the row of kindLeft only: how long the device still learns.
const schema = `CREATE TABLE IF NOT EXISTS unseen_logs (
	device  TEXT NOT NULL,
	kind    INTEGER NOT NULL,
	minutes INTEGER NOT NULL,
	text    TEXT NOT NULL,
	PRIMARY KEY (device, kind)
) WITHOUT ROWID`

// create makes the table, a new one if afresh.
func (w *Watcher) create(afresh bool) error {
	err := w.inTx(func(tx *sql.Tx) error {
		if afresh {
			if _, err := tx.Exec(`DROP TABLE IF EXISTS unseen_logs`); err != nil {
				return err
			}
		}
		_, err := tx.Exec(schema)
		return err
	})
	if err != nil {
		return fmt.Errorf("cannot create the table for never-seen logs: %w", err)
	}
	return nil
}

func (w *Watcher) inTx(f func(*sql.Tx) error) error {
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	return tx.Commit()
}

// rows calls f for every row of a query on the four columns.
func (w *Watcher) rows(query string, f func(key, entry)) error {
	rows, err := w.db.Query(query)
	if err == nil {
		for rows.Next() {
			var k key
			var e entry
			var kind int64
			if err = rows.Scan(&k.device, &kind, &e.left, &e.text); err != nil {
				break
			}
			k.kind = uint64(kind)
			f(k, e)
		}
		err = errors.Join(err, rows.Err(), rows.Close())
	}
	if err != nil {
		return fmt.Errorf("cannot read what was learned: %w", err)
	}
	return nil
}

func (w *Watcher) load() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rows(`SELECT device, kind, minutes, '' FROM unseen_logs`, func(k key, e entry) {
		d := w.devs[k.device]
		if d == nil {
			d = &device{name: k.device, seen: map[uint64]struct{}{}}
			w.devs[k.device] = d
		}
		w.all++
		if k.kind == kindLeft {
			d.left = min(max(e.left, 0), learnFor)
			return
		}
		d.seen[k.kind] = struct{}{}
	})
}

// save writes what is not saved yet. The caller holds dbMu.
func (w *Watcher) save() error {
	w.mu.Lock()
	list := w.unsaved
	held := w.held
	w.unsaved, w.held = map[key]entry{}, 0
	w.mu.Unlock()
	err := w.write(list, perTx)
	if err != nil {
		w.mu.Lock()
		w.held += held
		for k, e := range w.unsaved { // what came meanwhile is newer, but a forgetting still has to happen
			e.drop, e.wipe = e.drop || list[k].drop, e.wipe || list[k].wipe
			list[k] = e
		}
		w.unsaved = list
		w.mu.Unlock()
	}
	return err
}

// perTx is how many rows are written at once, so that alerts never wait long for the database.
const perTx = 2000

// write writes rows, so many at a time. What is forgotten goes first, so that kinds learned after a clearing are not
// deleted with the old ones. When it fails, those before stay written.
func (w *Watcher) write(list map[key]entry, perTx int) error {
	todo := make([]key, 0, len(list))
	for k, e := range list {
		if e.drop || e.wipe {
			todo = append(todo, k)
		}
	}
	for k, e := range list {
		if !e.drop && !e.wipe {
			todo = append(todo, k)
		}
	}
	for len(todo) > 0 {
		part := todo[:min(len(todo), perTx)]
		err := w.inTx(func(tx *sql.Tx) error {
			st, err := tx.Prepare(`INSERT INTO unseen_logs(device, kind, minutes, text) VALUES(?,?,?,?) ON CONFLICT(device, kind) DO UPDATE SET minutes = excluded.minutes`)
			if err != nil {
				return err
			}
			for _, k := range part {
				e := list[k]
				switch {
				case e.wipe:
					if _, err := tx.Exec(`DELETE FROM unseen_logs`); err != nil {
						return err
					}
					continue // no row of its own
				case e.drop:
					if _, err := tx.Exec(`DELETE FROM unseen_logs WHERE device = ? AND kind <> 0`, k.device); err != nil {
						return err
					}
				}
				if _, err := st.Exec(k.device, int64(k.kind), e.left, e.text); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("cannot save what was learned: %w", err)
		}
		todo = todo[len(part):]
	}
	return nil
}
