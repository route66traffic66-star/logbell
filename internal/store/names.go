package store

import (
	"database/sql"
	"sync"
	"time"
)

// Alerts are grouped by device name. Two devices can bear the same one: both unconfigured, or a copied configuration. Then
// one's alerts would hide behind the other's. So a name belongs to the address that used it first, and a second address using
// it at the same time gets the address added to its name: "sw1" and "sw1 (10.0.0.2)".
//
// A device whose address changes looks the same at first. What was acknowledged for good or silenced under the plain name
// is copied, so it stays quiet; and once nothing has come from the old address for a day the new one takes the name over.

const nameSchema = `
CREATE TABLE IF NOT EXISTS device_names (
	name  TEXT NOT NULL,
	addr  TEXT NOT NULL,
	owner INTEGER NOT NULL DEFAULT 0, -- 1 = this address has the plain name
	seen  INTEGER NOT NULL,
	PRIMARY KEY (name, addr)
) WITHOUT ROWID;
`

const (
	// nameLease is how long an address that is no longer heard of keeps its name.
	nameLease = 24 * time.Hour
	// maxNames limits the names kept in memory. Beyond it further devices are told by their name alone, as before.
	maxNames = 50000
)

// deviceNames knows which address has which name. Only names borne by several addresses are stored: for the others it does
// not matter who was first.
type deviceNames struct {
	mu    sync.Mutex
	names map[string]*nameHolders // by name
}

type nameHolders struct {
	owner string
	seen  map[string]time.Time // by address, the owner included
}

func (s *Store) loadNames() error {
	s.names.names = map[string]*nameHolders{}
	rows, err := s.db.Query(`SELECT name, addr, owner, seen FROM device_names`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, addr string
		var owner bool
		var seen int64
		if err := rows.Scan(&name, &addr, &owner, &seen); err != nil {
			return err
		}
		h := s.names.names[name]
		if h == nil {
			h = &nameHolders{seen: map[string]time.Time{}}
			s.names.names[name] = h
		}
		if owner {
			h.owner = addr
		}
		h.seen[addr] = unms(seen)
	}
	return rows.Err()
}

// DeviceName returns the name alerts about a device are grouped by, for a line it sent just now.
func (s *Store) DeviceName(host, addr string, now time.Time) string {
	if host == "" || addr == "" || host == addr {
		return host
	}
	n := &s.names
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.names[host]
	if h == nil {
		if len(n.names) < maxNames {
			n.names[host] = &nameHolders{owner: addr, seen: map[string]time.Time{addr: now}}
		}
		return host
	}
	_, known := h.seen[addr]
	h.seen[addr] = now
	if h.owner == addr {
		return host
	}
	full := host + " (" + addr + ")"
	switch {
	case now.Sub(h.seen[h.owner]) >= nameLease: // nothing from the old address for a day: this device took its place, or has always been it
		delete(h.seen, h.owner)
		h.owner = addr
		if known {
			s.note("keep what was acknowledged for "+full, s.copyHandling(full, host, true))
			s.saveNames(host, h)
		}
		return host
	case !known:
		s.note("keep what was acknowledged for "+host, s.copyHandling(host, full, false))
		s.saveNames(host, h)
	}
	return full
}

// saveNames stores who has a name, if several have it.
func (s *Store) saveNames(name string, h *nameHolders) {
	s.note("remember which device has which name", s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM device_names WHERE name = ?`, name); err != nil || len(h.seen) == 1 {
			return err
		}
		for addr, seen := range h.seen {
			if _, err := tx.Exec(`INSERT INTO device_names(name, addr, owner, seen) VALUES(?,?,?,?)`, name, addr, addr == h.owner, ms(seen)); err != nil {
				return err
			}
		}
		return nil
	}))
}

// copyHandling takes the permanent acknowledgements and running silences of one device name over to another. Those the new
// name already has win. With move they are taken away from the old one.
func (s *Store) copyHandling(from, to string, move bool) error {
	s.incMu.Lock()
	defer s.incMu.Unlock()
	return s.inTx(func(tx *sql.Tx) error {
		// A key is the name, or the name with more behind it such as a port.
		const which = ` WHERE (key = ? OR substr(key, 1, length(?) + 1) = ? || ' ') AND substr(key, 1, length(?) + 2) <> ? || ' ('`
		args := []any{from, from, from, from, from}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO alert_acks(rule, key, acked_by, comment, since, created_at, until, permanent)
			SELECT rule, ? || substr(key, length(?) + 1), acked_by, comment, since, created_at, until, permanent FROM alert_acks`+which+` AND (permanent = 1 OR until > ?)`,
			append(append([]any{to, from}, args...), ms(time.Now()))...); err != nil || !move {
			return err
		}
		_, err := tx.Exec(`DELETE FROM alert_acks`+which, args...)
		return err
	})
}

// tidyNames forgets names and addresses that have not been heard of for a month, and saves when the shared ones were last
// heard of. Called once an hour.
func (s *Store) tidyNames(now time.Time) {
	const forget = 30 * 24 * time.Hour
	n := &s.names
	n.mu.Lock()
	defer n.mu.Unlock()
	for name, h := range n.names {
		shared := len(h.seen) > 1
		for addr, seen := range h.seen {
			if now.Sub(seen) > forget && addr != h.owner {
				delete(h.seen, addr)
			}
		}
		if shared {
			s.saveNames(name, h)
		}
		if len(h.seen) == 1 && now.Sub(h.seen[h.owner]) > forget {
			delete(n.names, name)
		}
	}
}
