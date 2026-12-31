// Package store stores logs and alerts in SQLite (data/logbell.db), with history queries by time, device, severity, event and keyword;
// it also keeps recent data and per-minute statistics in memory for the monitoring page to show live.
//
// Writes: logs go through a buffered queue and one goroutine writes them in batches (at most 5000 entries or 200 ms) in a transaction; write errors are counted, recorded and reported in the health check,
// never silently lost; when the queue is full Add drops and counts, without blocking parsing and alerting (the drop count is visible on the system page and /healthz). Alerts are few and write synchronously.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver, no CGO needed

	"github.com/route66traffic66-star/logbell/internal/rules"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

const (
	recentSize = 2000
	alertSize  = 500
	batchMax   = 5000
	batchWait  = 200 * time.Millisecond
	queueCap   = 16384
	// queueBytes caps the write queue in bytes (estimated by syslog.Message.Size). When the disk cannot keep up, queued logs use at most this much memory
	// and further logs are dropped and counted. The count cap queueCap binds first for short logs, the byte cap for long ones.
	queueBytes = 128 << 20
)

// deleteStep is the rows deleted per step when cleaning expired data, avoiding long DB locks (shrunk in tests to cover the batched logic).
var deleteStep = 20000

// logSchema is the log body tables: old versions kept everything in the main DB; now each day has its own shard file with a copy (see shard.go).
const logSchema = `
CREATE TABLE IF NOT EXISTS logs (
	id       INTEGER PRIMARY KEY,
	ts       INTEGER NOT NULL, -- receive time, Unix milliseconds
	dev_ts   INTEGER,          -- time reported by the device
	source   TEXT NOT NULL,
	input    TEXT,
	host     TEXT,
	severity INTEGER NOT NULL,
	vendor   TEXT,
	module   TEXT,
	mnemonic TEXT,
	message  TEXT,
	raw      TEXT NOT NULL,
	fields   TEXT,             -- JSON
	events   TEXT,             -- ",port_down,bgp_down,", display only; filtering uses log_events
	known    INTEGER NOT NULL,
	matches  TEXT,             -- JSON: []syslog.RuleMatch, the rules this line matched and the push outcome
	tail     INTEGER           -- the message is the end of raw, from this byte on, and not stored a second time; NULL = message holds it
);
CREATE INDEX IF NOT EXISTS logs_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS logs_host_ts ON logs(host, ts);
CREATE INDEX IF NOT EXISTS logs_source_ts ON logs(source, ts);
-- filtering by event uses this primary key instead of a LIKE scan of logs.events
CREATE TABLE IF NOT EXISTS log_events (
	event  TEXT NOT NULL,
	log_id INTEGER NOT NULL,
	PRIMARY KEY (event, log_id)
) WITHOUT ROWID;
-- purge deletes log_events by log_id range; the primary key is (event, log_id), so without this index every purge scans the table.
-- The schema runs on every Open, so existing databases gain the index.
CREATE INDEX IF NOT EXISTS log_events_log_id ON log_events(log_id);
-- full-text keyword search: the trigram tokenizer matches any substring; the original text is not stored (content='') and rows can be deleted by rowid
CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(raw, content='', contentless_delete=1, tokenize='trigram');
`

const schema = logSchema + `
CREATE TABLE IF NOT EXISTS alerts (
	id       INTEGER PRIMARY KEY,
	ts       INTEGER NOT NULL,
	rule     TEXT,
	key      TEXT,
	host     TEXT,
	addr     TEXT,
	severity TEXT,
	text     TEXT,
	merged   TEXT,
	data     TEXT NOT NULL,     -- full alert JSON
	push_id  INTEGER            -- the notification it went out with, see pushes; NULL when none did
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
-- the highest log id ever allocated: ids are never reused, even after
-- every log is purged and the store restarts
CREATE TABLE IF NOT EXISTS store_meta (
	name  TEXT PRIMARY KEY,
	value INTEGER NOT NULL
) WITHOUT ROWID;
`

// Store is the log and alert store.
type Store struct {
	db        *sql.DB // main DB: alerts, settings data, and logs left by old versions
	retention int

	shDir  string // shard directory <data>/logs
	shMu   sync.RWMutex
	incMu  sync.Mutex // serializes incident/ack write transactions to prevent SQLITE_BUSY under concurrent bursts
	shards []*shard   // old logs (main DB) first, then ascending by date
	// retiring holds, by day, a channel closed once dropShardsBefore has
	// finished deleting that day's files. Guarded by shMu. shardForDay
	// waits on it, so a shard recreated for the same day (the clock stepped
	// back into an expired week) can never be deleted under its writer.
	retiring   map[string]chan struct{}
	unreadable []string // damaged shard files that were set aside, see setAside; not changed after Open
	nextID     int64    // most recently allocated log id; modified only by the writer goroutine (initialized at Open)

	insertMu   sync.Mutex   // held while a batch is stored, see learnSkew
	indexAgain atomic.Int64 // no indexing before this (Unix milliseconds), after a failure

	stopImproving context.CancelFunc // see improver
	improved      chan struct{}

	q      chan queued
	qbytes *syslog.Budget // bytes of logs in the queue, see queueBytes
	flushc chan chan struct{}
	done   chan struct{}
	qmu    sync.RWMutex // guards closed: after close Add no longer enqueues
	closed bool

	written  atomic.Int64
	dropped  atomic.Int64  // entries dropped when writing cannot keep up and the queue is full
	patience time.Duration // how long Add waits for a full queue; see enqueueWait
	stuck    atomic.Bool   // the queue stayed full that long: nobody waits for it until it takes a log again
	dropT    atomic.Int64  // time of the most recent drop (Unix seconds)
	errCount atomic.Int64
	errMu    sync.Mutex
	lastErr  error
	lastErrT time.Time

	faultMu sync.RWMutex
	faults  map[string]map[int64]bool // what is down, see syslog.Message.Down, to the active incidents that wait for its return

	names deviceNames

	// Listening is since when logs are received; set once at the start. A source counts as silent only from then on.
	Listening time.Time
	// RuleNotifies tells whether a rule still sends notifications; set once at the start. Nil: every rule does.
	RuleNotifies func(rule string) bool

	healthMu        sync.Mutex
	flushMu         sync.Mutex // serializes flushHealth, see there
	pendingMatches  map[string]*pendingMatch
	lastHealthFlush time.Time

	mu      sync.Mutex
	recent  []syslog.Message // ring buffer
	pos     int
	alerts  []rules.Alert
	buckets map[int64]*Bucket // one bucket per minute, 60 minutes kept
	any     atomic.Bool       // a log has been received (including before restart); see Stats.Any
	subs    map[chan syslog.Message]struct{}
}

type Bucket struct {
	Total   int            `json:"total"`
	ByLevel map[string]int `json:"by_level"`
	ByHost  map[string]int `json:"by_host"`
}

// Retention is the database retention in days; 0 means no cleanup.
func (s *Store) Retention() int { return s.retention }

// Open opens (or creates) the database. retentionDays <= 0 means no cleanup.
func Open(dir string, retentionDays int) (*Store, error) {
	return openStore(dir, retentionDays, enqueueWait, queueBytes)
}

// openStore is Open with the queue patience and byte budget named, so tests
// set them before the writer starts instead of swapping fields under it.
func openStore(dir string, retentionDays int, patience time.Duration, budgetBytes int64) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // the directory itself is owner-only, so WAL and other temp files are protected with it
		return nil, err
	}
	path := filepath.Join(dir, "logbell.db")
	dsn := "file:" + path + "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=foreign_keys(ON)&_pragma=cache_size(-16384)&_pragma=temp_store(MEMORY)&_pragma=wal_autocheckpoint(4000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// The main DB now mostly holds alerts and settings (logs live in shards). The page cache is per connection: 64 MB x 4 connections was 256 MB at worst;
	// now 16 MB, and connections idle for two minutes are closed, releasing their cache.
	db.SetMaxOpenConns(4)
	db.SetConnMaxIdleTime(2 * time.Minute)
	if _, err := db.Exec(schema + infoSchema + healthSchema + silenceSchema + handlingSchema + incidentSchema + pushSchema + nameSchema + absentSchema); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot initialize the database: %w", err), db.Close())
	}
	// Backfill columns added after the tables first shipped; on a fresh database the
	// CREATE TABLE above already has them and the ALTER is a duplicate-column no-op.
	for _, stmt := range append([]string{
		`ALTER TABLE alert_acks ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE logs ADD COLUMN matches TEXT`,
		`ALTER TABLE logs ADD COLUMN tail INTEGER`,
		`ALTER TABLE alerts ADD COLUMN push_id INTEGER`,
		`ALTER TABLE source_state ADD COLUMN notify INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE push_channels ADD COLUMN person TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE alert_mutes ADD COLUMN repeat TEXT NOT NULL DEFAULT ''`,
	}, incidentColumns...) {
		if err := addColumn(db, stmt); err != nil {
			return nil, errors.Join(fmt.Errorf("cannot migrate the database: %w", err), db.Close())
		}
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS alerts_push ON alerts(push_id) WHERE push_id IS NOT NULL`); err != nil {
		return nil, errors.Join(fmt.Errorf("cannot index the delivery log: %w", err), db.Close())
	}
	if err := setMergePolicy(db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := chmodOwnerOnly(path); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	s := &Store{db: db, retention: retentionDays, q: make(chan queued, queueCap), qbytes: syslog.NewBudget(budgetBytes), flushc: make(chan chan struct{}), done: make(chan struct{}),
		buckets: map[int64]*Bucket{}, subs: map[chan syslog.Message]struct{}{}, patience: patience}
	if err := s.loadAlerts(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := s.loadFaults(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := s.loadNames(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := migrate(db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := s.loadShards(dir); err != nil {
		return nil, errors.Join(err, s.closeShards(), db.Close())
	}
	if err := s.warmBuckets(time.Now()); err != nil {
		return nil, errors.Join(err, s.closeShards(), db.Close())
	}
	go s.writer()
	ctx, stop := context.WithCancel(context.Background())
	s.stopImproving, s.improved = stop, make(chan struct{})
	go s.improver(ctx)
	return s, nil
}

// fail records one write error: counts it, saves the latest error, logs at most once a minute.
func (s *Store) fail(what string, err error) {
	s.errCount.Add(1)
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if time.Since(s.lastErrT) > time.Minute {
		log.Printf("Critical: %s failed: %v (%d times so far)", what, err, s.errCount.Load())
	}
	s.lastErr, s.lastErrT = err, time.Now()
}

// chmodOwnerOnly makes a database and its WAL/SHM files owner-only. The
// WAL and SHM files appear only after the first write, so a missing one is
// not an error.
func chmodOwnerOnly(path string) error {
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// note records err through fail when it is not nil. Used for the
// bookkeeping writes (rule health, silence state, cleanup) whose caller has
// no error to return: the failure still reaches Health, /readyz and the log.
func (s *Store) note(what string, err error) {
	if err != nil {
		s.fail(what, err)
	}
}

// execNote runs a bookkeeping statement and records a failure through note.
func (s *Store) execNote(what, query string, args ...any) {
	_, err := s.db.Exec(query, args...)
	s.note(what, err)
}

// scanNote reads one optional row: no row leaves dst untouched; any other
// error is recorded through note.
func (s *Store) scanNote(what string, row *sql.Row, dst ...any) {
	if err := row.Scan(dst...); err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.note(what, err)
	}
}

// Health returns the write state: ok is false when a write error occurred within the last minute.
func (s *Store) Health() (ok bool, detail string) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	detail = fmt.Sprintf("%d written, %d write errors, %d dropped, %d queued", s.written.Load(), s.errCount.Load(), s.dropped.Load(), len(s.q)) + s.waitingForIndex()
	if s.lastErr != nil && time.Since(s.lastErrT) < time.Minute {
		return false, detail + ", latest error: " + s.lastErr.Error()
	}
	if t := s.dropT.Load(); t > 0 && time.Since(time.Unix(t, 0)) < time.Minute {
		return false, detail + ", logs were dropped in the last minute because disk writes are too slow"
	}
	return true, detail
}

// Add takes one log: updates in-memory statistics, pushes to live subscribers, and queues it for the DB. Concurrency-safe.
func (s *Store) Add(m syslog.Message) {
	s.mu.Lock()
	if len(s.recent) < recentSize {
		s.recent = append(s.recent, m)
	} else {
		s.recent[s.pos] = m
		s.pos = (s.pos + 1) % recentSize
	}
	min := m.Received.Unix() / 60
	b := s.buckets[min]
	if b == nil {
		b = &Bucket{ByLevel: map[string]int{}, ByHost: map[string]int{}}
		s.buckets[min] = b
		for k := range s.buckets {
			if k < min-60 {
				delete(s.buckets, k)
			}
		}
	}
	b.Total++
	b.ByLevel[m.Level]++
	h := m.Host
	if h == "" {
		h = m.Source
	}
	b.ByHost[h]++
	s.any.Store(true)
	for c := range s.subs {
		select {
		case c <- m:
		default: // slow pages are skipped directly, never blocking reception
		}
	}
	s.mu.Unlock()
	s.qmu.RLock()
	defer s.qmu.RUnlock()
	if s.closed {
		s.fail("write logs", errors.New("the store is closed"))
		return
	}
	// When the queue is full the caller waits for the writer. It is the goroutine that handles the logs, so waiting holds
	// back the senders: TCP slows down instead of losing lines, and UDP is dropped and counted at the receive queue.
	// A disk that takes nothing for patience must not stop rules and alerts with it: from then on logs are dropped
	// and counted without waiting, until the queue takes one again. The count shows on the system page and /healthz.
	cost := m.Size()
	for wait := s.patience; ; wait -= enqueuePoll {
		if s.enqueue(m, cost) {
			s.stuck.Store(false)
			return
		}
		if wait <= 0 || s.stuck.Load() {
			break
		}
		time.Sleep(enqueuePoll)
	}
	s.stuck.Store(true)
	s.dropped.Add(1)
	s.dropT.Store(time.Now().Unix())
}

const enqueuePoll = 2 * time.Millisecond

// enqueueWait is how long a full queue is waited for before the disk counts as stuck. One batch takes more than a
// second when the full-text index merges, so it has to be well above that.
const enqueueWait = 3 * time.Second

func (s *Store) enqueue(m syslog.Message, cost int64) bool {
	if !s.qbytes.Take(cost, false) {
		return false
	}
	select {
	case s.q <- queued{m, cost}:
		return true
	default:
		s.qbytes.Give(cost)
		return false
	}
}

// queued is one write-queue item: the log and its size computed at enqueue (returned with the same number, so the account never drifts).
type queued struct {
	m    syslog.Message
	cost int64
}

// Dropped returns the number of logs dropped because writing could not keep up.
func (s *Store) Dropped() int64 { return s.dropped.Load() }

// WriteErrors returns the number of failed database writes since startup.
func (s *Store) WriteErrors() int64 { return s.errCount.Load() }

// Written returns the number of logs committed to disk.
func (s *Store) Written() int64 { return s.written.Load() }

// Pending returns the number queued awaiting write (excluding the batch the writer is currently assembling).
func (s *Store) Pending() int { return len(s.q) }

// addColumn runs one ALTER TABLE ... ADD COLUMN migration, treating an
// already-existing column as success; any other failure is returned.
func addColumn(db *sql.DB, stmt string) error {
	if _, err := db.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
		return err
	}
	return nil
}

// migrate backfills events that old versions stored only in logs.events into log_events (once only).
func migrate(db *sql.DB) error {
	var v int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v >= 1 {
		return nil
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO log_events(event, log_id)
		SELECT j.value, l.id FROM logs l, json_each('["' || replace(substr(l.events, 2, length(l.events) - 2), ',', '","') || '"]') j
		WHERE length(l.events) > 2`)
	if err != nil {
		return fmt.Errorf("cannot migrate the event index: %w", err)
	}
	_, err = db.Exec(`PRAGMA user_version = 1`)
	return err
}

func (s *Store) writer() {
	defer close(s.done)
	t := time.NewTicker(batchWait)
	defer t.Stop()
	last, indexed := time.Now(), time.Now()
	batch := make([]syslog.Message, 0, batchMax)
	var batchBytes int64 // bytes held by this batch: returned to qbytes only after writing, so the cap covers both the queue and the batch in hand
	flush := func() {
		defer func() { s.qbytes.Give(batchBytes); batchBytes = 0 }()
		if len(batch) > 0 {
			// Each shard already retried internally; the day that ultimately failed counts as dropped, keeping "written + dropped = received" always balanced, never silently short.
			w, d, _ := s.insert(batch) // insert records each failed day through fail and counts it as dropped
			s.written.Add(int64(w))
			s.dropped.Add(int64(d))
			clear(batch) // the lines are stored: do not keep them alive until the next batch
			batch = batch[:0]
		}
	}
	// ready is always readable while there is enough to index and no hurry to store.
	ready := make(chan struct{})
	close(ready)
	var idle chan struct{}
	for {
		select {
		case e, ok := <-s.q:
			if !ok {
				flush()
				for until := time.Now().Add(closeIndexing); time.Now().Before(until) && s.indexNext(time.Now()); {
				}
				return
			}
			batchBytes += e.cost
			if batch = append(batch, e.m); len(batch) < batchMax {
				continue
			}
			flush()
			s.catchUpIndex(time.Now())
		case reply := <-s.flushc: // first collect everything queued at this moment, then write to the DB
			for n := len(s.q); n > 0; n-- {
				if e, ok := <-s.q; ok {
					batchBytes += e.cost
					batch = append(batch, e.m)
				}
			}
			flush()
			close(reply)
		case now := <-t.C:
			flush()
			s.maybeFlushHealth(now)
			if now.Sub(last) > time.Hour {
				last = now
				s.purge(now)
				s.tidyNames(now)
			}
			s.catchUpIndex(now)
		case <-idle:
			s.indexNext(time.Now())
			indexed = time.Now()
		}
		idle = nil
		if n := s.Unindexed(); len(s.q) < busyQueue && (n >= indexStep || (n > 0 && time.Since(indexed) >= indexWait)) && time.Now().UnixMilli() >= s.indexAgain.Load() {
			idle = ready
		}
	}
}

// insert writes a whole batch in one transaction with multi-row inserts: logs and events in chunked multi-row INSERTs. With per-row Exec, 2-3 driver round trips per entry were the main cost;
// multi-row cuts round trips to about a hundredth. Order matches enqueue order; ids return in insertion order.
// Any chunk failing rolls back the whole batch; the writer retries or counts the whole batch dropped, and the accounts do not change.
const (
	logChunk   = 200 // 200 rows x 17 columns = 3400 parameters, far below the SQLite limit
	eventChunk = 500
)

func placeholders(rows, cols int) string {
	one := "(" + strings.TrimSuffix(strings.Repeat("?,", cols), ",") + ")"
	return strings.TrimSuffix(strings.Repeat(one+",", rows), ",")
}

// insert groups a batch of logs by UTC receive date, each group written in one transaction in its shard.
// Each group retries and accounts separately: one day's DB failing drops only that group, other days are unaffected, and "written + dropped = received" still balances.
func (s *Store) insert(ms []syslog.Message) (written, dropped int, err error) {
	// Ids are allocated in arrival order before grouping by day, so id
	// order is receive order even when the clock jumps back across a day
	// boundary inside one batch. A dropped group burns its ids.
	base := s.nextID
	s.nextID = base + int64(len(ms))
	if len(ms) > 0 {
		// Persist the allocation before any line is stored: a crash then
		// burns these ids instead of reusing them after a restart, even
		// if every stored log is purged meanwhile.
		if _, err := s.db.Exec(`INSERT INTO store_meta(name, value) VALUES('next_id', ?)
			ON CONFLICT(name) DO UPDATE SET value = MAX(value, excluded.value)`, s.nextID); err != nil {
			s.fail("record the log id allocation", err)
			return 0, len(ms), err
		}
	}
	type group struct {
		ms  []syslog.Message
		ids []int64
	}
	groups := map[string]*group{}
	var days []string
	for i, m := range ms {
		d := dayOf(m.Received.UnixMilli())
		g, ok := groups[d]
		if !ok {
			g = &group{}
			groups[d] = g
			days = append(days, d)
		}
		g.ms = append(g.ms, m)
		g.ids = append(g.ids, base+int64(i)+1)
	}
	sort.Strings(days)
	for _, d := range days {
		g := groups[d].ms
		var gerr error
		for attempt := 0; attempt < 4; attempt++ {
			if gerr = s.insertDay(d, g, groups[d].ids); gerr == nil {
				break
			}
			if !strings.Contains(gerr.Error(), "locked") && !strings.Contains(gerr.Error(), "busy") {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
		}
		if gerr != nil {
			dropped += len(g)
			s.dropT.Store(time.Now().Unix())
			s.fail(fmt.Sprintf("write %[2]d logs to %[1]s", d, len(g)), gerr)
			err = gerr
			continue
		}
		written += len(g)
	}
	return written, dropped, err
}

// insertDay writes one day's batch in a single transaction with multi-row inserts, under the ids allocated by insert.
// The full-text index follows later, see indexer.go. Any chunk failing rolls back the whole transaction; a retry reuses the same ids.
func (s *Store) insertDay(day string, ms []syslog.Message, ids []int64) error {
	// A retention sweep can retire this day's shard between finding it and
	// pinning it; shardForDay then waits for the deletion and recreates it.
	// Bounded, so a sweep that keeps expiring the day the clock stepped
	// back into surfaces as a counted drop instead of stalling the writer.
	var sh *shard
	var release func()
	for attempt := 0; ; attempt++ {
		var err error
		sh, err = s.shardForDay(day)
		if err != nil {
			return err
		}
		var ok bool
		if release, ok = sh.hold(); ok {
			break
		}
		if attempt >= 3 {
			return fmt.Errorf("shard %s retired during write", day)
		}
	}
	defer release()
	s.insertMu.Lock()
	defer s.insertMu.Unlock()
	tx, err := sh.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for lo := 0; lo < len(ms); lo += logChunk {
		hi := min(lo+logChunk, len(ms))
		args := make([]any, 0, (hi-lo)*17)
		for i, m := range ms[lo:hi] {
			var fields []byte
			if len(m.Fields) > 0 {
				fields, _ = json.Marshal(m.Fields) // map[string]string always marshals
			}
			var matches []byte
			if len(m.Matches) > 0 {
				matches, _ = json.Marshal(m.Matches) // plain struct slice always marshals
			}
			ev := ""
			if len(m.Events) > 0 {
				ev = "," + strings.Join(m.Events, ",") + ","
			}
			message, tail := m.Message, any(nil)
			if message != "" && strings.HasSuffix(m.Raw, message) {
				message, tail = "", len(m.Raw)-len(message)
			}
			args = append(args, ids[lo+i], m.Received.UnixMilli(), m.Time.UnixMilli(), m.Source, m.Input, m.Host, m.Severity, m.Vendor, m.Module,
				m.Mnemonic, message, m.Raw, string(fields), ev, m.Known, string(matches), tail)
		}
		if _, err := tx.Exec(`INSERT INTO logs(id,ts,dev_ts,source,input,host,severity,vendor,module,mnemonic,message,raw,fields,events,known,matches,tail) VALUES`+
			placeholders(hi-lo, 17), args...); err != nil {
			return err
		}
	}
	type evRow struct {
		event string
		id    int64
	}
	var evs []evRow
	for i, m := range ms {
		for _, e := range m.Events {
			evs = append(evs, evRow{e, ids[i]})
		}
	}
	for lo := 0; lo < len(evs); lo += eventChunk {
		hi := min(lo+eventChunk, len(evs))
		args := make([]any, 0, (hi-lo)*2)
		for _, r := range evs[lo:hi] {
			args = append(args, r.event, r.id)
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO log_events(event, log_id) VALUES`+placeholders(hi-lo, 2), args...); err != nil {
			return err
		}
	}
	if known := sh.skew.Load(); known >= 0 {
		s.shMu.RLock()
		skew, newest := known, sh.maxTS
		s.shMu.RUnlock()
		for _, m := range ms {
			ts := m.Received.UnixMilli()
			skew, newest = max(skew, newest-ts), max(newest, ts)
		}
		if skew > known {
			if _, err := tx.Exec(setSkew, skew); err != nil {
				return err
			}
			sh.skew.Store(skew) // before the lines can be seen; too much of it does no harm
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	minTS, maxTS := ms[0].Received.UnixMilli(), ms[0].Received.UnixMilli()
	for _, m := range ms {
		t := m.Received.UnixMilli()
		minTS, maxTS = min(minTS, t), max(maxTS, t)
	}
	s.noteRange(sh, ids[0], ids[len(ids)-1], minTS, maxTS)
	return nil
}

// purge deletes logs and alerts beyond the retention days, in batches of
// exactly the expired lines, one transaction per batch, never locking
// the DB for long. Deleting by id range would take unexpired lines with
// it when a clock step back interleaved the two.
func (s *Store) purge(now time.Time) {
	if s.retention <= 0 {
		return
	}
	s.purgeBefore(now.AddDate(0, 0, -s.retention).UnixMilli())
}

// PurgeOldestDay deletes the earliest day of logs and alerts in the DB, returning what was deleted (a date, or "the week from some date"); with only today left it deletes nothing.
// Called when the disk is nearly full and the file archive has nothing left to delete. Shards are one file per week: if the earliest week is wholly past, delete the whole file and free disk at once;
// if the earliest week contains today, delete only its earliest day's rows (pages are reused by new logs; the file does not shrink but stops growing).
// Logs old versions left in the main DB are deleted by calendar day in the loc timezone.
func (s *Store) PurgeOldestDay(now time.Time, loc *time.Location) (string, error) {
	return s.PurgeOldestDayIf(now, loc, nil)
}

// PurgeOldestDayIf skips cleanup unless the selected shard directory
// passes the supplied disk check. A nil check preserves manual cleanup.
func (s *Store) PurgeOldestDayIf(now time.Time, loc *time.Location, check func(string) bool) (string, error) {
	todayStart, _ := dayBounds(now.UTC().Format("2006-01-02"))
	s.shMu.RLock()
	var oldest *shard
	if len(s.shards) > 0 {
		oldest = s.shards[0]
	}
	s.shMu.RUnlock()
	if oldest == nil || (check != nil && !check(filepath.Dir(oldest.path))) {
		return "", nil
	}
	if oldest.day != "" {
		_, end := dayBounds(oldest.day)
		if end <= todayStart { // the whole week is before today
			s.purgeBefore(end)
			return oldest.day + " (week starting)", nil
		}
		// the earliest week is the current week: delete only its earliest UTC day
		release, ok := oldest.hold()
		if !ok {
			return "", nil
		}
		defer release()
		var minTS sql.NullInt64
		if err := oldest.db.QueryRow(`SELECT MIN(ts) FROM logs`).Scan(&minTS); err != nil || !minTS.Valid {
			return "", err
		}
		d0 := time.UnixMilli(minTS.Int64).UTC()
		dayEnd := time.Date(d0.Year(), d0.Month(), d0.Day()+1, 0, 0, 0, 0, time.UTC).UnixMilli()
		if dayEnd > todayStart {
			return "", nil // the earliest is today
		}
		if err := s.purgeShardRows(oldest, dayEnd); err != nil {
			return "", err
		}
		return d0.Format("2006-01-02"), nil
	}
	var min sql.NullInt64
	if err := s.db.QueryRow(`SELECT MIN(ts) FROM logs`).Scan(&min); err != nil || !min.Valid {
		return "", err
	}
	first := time.UnixMilli(min.Int64).In(loc)
	y, m, d := first.Date()
	end := time.Date(y, m, d+1, 0, 0, 0, 0, loc)
	ny, nm, nd := now.In(loc).Date()
	if !end.Before(time.Date(ny, nm, nd, 0, 0, 0, 0, loc).Add(time.Second)) {
		return "", nil // the earliest is today
	}
	s.purgeBefore(end.UnixMilli())
	return first.Format("2006-01-02"), nil
}

// purgeBefore deletes logs and alerts received before cut (Unix milliseconds): fully expired shard days delete the file directly;
// old logs in the main DB are deleted batched by id, one transaction per batch, never locking the DB for long.
func (s *Store) purgeBefore(cut int64) {
	s.purgeIncidentsBefore(cut)
	s.dropShardsBefore(cut)
	// The week straddling the cutoff (at most one file): delete its pre-cut rows in batches, keeping retention exact instead of holding up to 6 extra days.
	for _, sh := range s.shardsFor(0, cut, 0) {
		if sh.day != "" {
			release, ok := sh.hold()
			if !ok {
				continue
			}
			s.note("prune expired logs "+sh.day, s.purgeShardRows(sh, cut))
			release()
		}
	}
	for {
		n, err := deleteExpiredDB(s.db, cut)
		if err != nil {
			s.fail("prune expired logs", err)
			return
		}
		if n == 0 {
			break
		}
	}
	s.refreshLegacy()
	if _, err := s.db.Exec(`DELETE FROM alerts WHERE ts < ?`, cut); err != nil {
		s.fail("prune expired alerts", err)
	}
	s.purgePushesBefore(cut)
}

// refreshLegacy re-reads the old-log range in the main DB; once emptied it leaves the shard list.
func (s *Store) refreshLegacy() {
	s.shMu.Lock()
	defer s.shMu.Unlock()
	if len(s.shards) == 0 || s.shards[0].day != "" {
		return
	}
	lg := s.shards[0]
	if err := lg.stats(); err != nil {
		s.fail("read the range of old logs", err)
		return
	}
	if lg.maxID == 0 {
		s.shards = s.shards[1:]
	}
}

// purgeShardRows deletes, in batches, rows in one shard received before cut, and updates its id/time range.
func (s *Store) purgeShardRows(sh *shard, cut int64) error {
	for {
		n, err := deleteExpiredDB(sh.db, cut)
		if err != nil {
			s.fail("prune expired logs", err)
			return err
		}
		if n == 0 {
			break
		}
	}
	s.shMu.Lock()
	defer s.shMu.Unlock()
	return sh.stats()
}

// deleteExpiredDB deletes one batch of at most deleteStep lines received
// before cut, with their full-text and event index entries, and returns
// how many went. Exactly those lines: an expired line stored after an
// unexpired one (the clock stepped back) must not take it along.
func deleteExpiredDB(db *sql.DB, cut int64) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id FROM logs WHERE ts < ? ORDER BY id LIMIT ?`, cut, deleteStep)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return 0, err
	}
	for _, stmt := range []string{
		`DELETE FROM logs WHERE id IN (SELECT value FROM json_each(?))`,
		`DELETE FROM logs_fts WHERE rowid IN (SELECT value FROM json_each(?))`,
		`DELETE FROM log_events WHERE log_id IN (SELECT value FROM json_each(?))`,
	} {
		if _, err := tx.Exec(stmt, string(list)); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(ids), nil
}

// Flush writes logs received up to this moment to the database, then returns.
func (s *Store) Flush() {
	s.flushHealth()
	s.flushQueue()
}

// flushQueue writes queued logs to the database without flushing rule-health
// statistics; a no-op once the store is closed.
func (s *Store) flushQueue() {
	reply := make(chan struct{})
	select {
	case s.flushc <- reply:
		<-reply
	case <-s.done:
	}
}

// AddAlert saves an alert and returns its number; on failure it records a write error and returns 0.
func (s *Store) AddAlert(a rules.Alert) int64 {
	s.mu.Lock()
	s.alerts = append(s.alerts, a)
	if len(s.alerts) > alertSize {
		s.alerts = s.alerts[len(s.alerts)-alertSize:]
	}
	s.mu.Unlock()
	var id int64
	b, err := json.Marshal(a)
	if err == nil {
		var res sql.Result
		if res, err = s.db.Exec(`INSERT INTO alerts(ts,rule,key,host,addr,severity,text,merged,data) VALUES(?,?,?,?,?,?,?,?,?)`,
			a.Time.UnixMilli(), a.Rule, a.Key, a.Host, a.Addr, a.Severity, firstNonEmpty(a.Text, a.Message), a.Merged, string(b)); err == nil {
			id, err = res.LastInsertId()
		}
	}
	if err != nil {
		s.fail("write alert", err)
	}
	s.recordAlertHealth(a)
	return id
}

func (s *Store) loadAlerts() error {
	rows, err := s.db.Query(`SELECT data FROM (SELECT id, data FROM alerts ORDER BY id DESC LIMIT ?) ORDER BY id`, alertSize)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var a rules.Alert
		if err := rows.Scan(&d); err != nil {
			return err
		}
		if json.Unmarshal([]byte(d), &a) == nil {
			s.alerts = append(s.alerts, a)
		}
	}
	return rows.Err()
}

// Alerts returns recent alerts (in memory, newest first), with current ack state added.
func (s *Store) Alerts() []rules.Alert {
	s.mu.Lock()
	out := make([]rules.Alert, len(s.alerts))
	for i, a := range s.alerts {
		out[len(out)-1-i] = a
	}
	s.mu.Unlock()
	s.overlayAcks(out, time.Now())
	s.overlayRecoveries(out)
	return out
}

// Recent returns recent logs in memory (newest first), filterable by keyword, maximum severity and device.
func (s *Store) Recent(q string, maxSev int, host string, limit int) []syslog.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	q = strings.ToLower(q)
	out := []syslog.Message{}
	n := len(s.recent)
	for i := 0; i < n && len(out) < limit; i++ {
		m := s.recent[(s.pos-1-i+2*n)%n]
		if m.Severity > maxSev || (host != "" && m.Host != host && m.Source != host) ||
			(q != "" && !strings.Contains(strings.ToLower(m.Raw), q)) {
			continue
		}
		out = append(out, m)
	}
	return out
}

// AlertQuery is the history alert query condition.
type AlertQuery struct {
	From, To time.Time
	Text     string // keyword contained in the rule name, target or content
	Host     string
	BeforeID int64
	Limit    int

	// These look only at the alerts of a notification, and there Text is a list of words that may also be in the log lines.
	Push int64   // the notification they went out with
	IDs  []int64 // these alerts, when not nil
}

// AlertRow is one alert in a query result.
type AlertRow struct {
	ID int64 `json:"id"`
	rules.Alert
}

// QueryAlerts queries history alerts by condition, newest first.
func (s *Store) QueryAlerts(ctx context.Context, q AlertQuery) ([]AlertRow, error) {
	where, args := []string{"1=1"}, []any{}
	add := func(c string, a ...any) { where = append(where, c); args = append(args, a...) }
	if !q.From.IsZero() {
		add("ts >= ?", q.From.UnixMilli())
	}
	if !q.To.IsZero() {
		add("ts < ?", q.To.UnixMilli())
	}
	if q.Host != "" {
		add("(host = ? OR addr = ?)", q.Host, q.Host)
	}
	if q.Push > 0 {
		add("push_id = ?", q.Push)
	}
	if q.IDs != nil {
		ids, err := json.Marshal(q.IDs)
		if err != nil {
			return nil, err
		}
		add("id IN (SELECT value FROM json_each(?))", string(ids))
	}
	if words := strings.Fields(q.Text); (q.Push > 0 || q.IDs != nil) && len(words) <= maxSearchTerms {
		for _, w := range words {
			add(alertWords, repeat("%"+likeEscape(w)+"%", 6)...)
		}
	} else if t := strings.TrimSpace(q.Text); t != "" {
		p := "%" + likeEscape(t) + "%"
		add(`(rule LIKE ? ESCAPE '\' OR key LIKE ? ESCAPE '\' OR text LIKE ? ESCAPE '\')`, p, p, p)
	}
	if q.BeforeID > 0 {
		add("id < ?", q.BeforeID)
	}
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, data FROM alerts a WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertRow{}
	for rows.Next() {
		var r AlertRow
		var d string
		if err := rows.Scan(&r.ID, &d); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(d), &r.Alert); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	alerts := make([]rules.Alert, len(out))
	for i := range out {
		alerts[i] = out[i].Alert
	}
	s.overlayAcks(alerts, time.Now())
	s.overlayRecoveries(alerts)
	for i := range out {
		out[i].RecoveredAt = alerts[i].RecoveredAt
		out[i].AckedBy, out[i].AckNote, out[i].AckPermanent = alerts[i].AckedBy, alerts[i].AckNote, alerts[i].AckPermanent
	}
	return out, nil
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

type Stats struct {
	Total    int            `json:"total"`
	ByLevel  map[string]int `json:"by_level"`
	Hosts    int            `json:"hosts"` // distinct hosts in the last 60 minutes (TopHosts is capped at 10)
	TopHosts []HostCount    `json:"top_hosts"`
	PerMin   []int          `json:"per_min"` // per-minute counts for the last 60 minutes, oldest first
	Any      bool           `json:"any"`     // whether the DB has ever held a log (not limited to 60 minutes); the console uses it to decide whether to show onboarding
}

type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// warmBuckets rebuilds per-minute statistics from the last 60 minutes of logs in the DB. Without it, after a restart or upgrade
// the overview shows 0 entries and prompts "no logs received yet" while the log table below is full.
func (s *Store) warmBuckets(now time.Time) error {
	s.any.Store(s.hasLogs())
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shardsFor(now.Add(-time.Hour).UnixMilli(), 0, 0) {
		release, ok := sh.hold()
		if !ok {
			continue
		}
		err := s.warmFrom(sh.db, now)
		release()
		if err != nil {
			return fmt.Errorf("cannot read recent log statistics: %w", err)
		}
	}
	return nil
}

// warmFrom counts the last 60 minutes of logs in one DB into the per-minute statistics (the caller holds s.mu).
func (s *Store) warmFrom(db *sql.DB, now time.Time) error {
	rows, err := db.Query(`SELECT ts, severity, COALESCE(host,''), source FROM logs WHERE ts > ?`, now.Add(-time.Hour).UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ts int64
		var sev int
		var host, src string
		if err := rows.Scan(&ts, &sev, &host, &src); err != nil {
			return err
		}
		min := ts / 60000
		b := s.buckets[min]
		if b == nil {
			b = &Bucket{ByLevel: map[string]int{}, ByHost: map[string]int{}}
			s.buckets[min] = b
		}
		b.Total++
		if sev >= 0 && sev < len(syslog.Severity) {
			b.ByLevel[syslog.Severity[sev]]++
		}
		if host == "" {
			host = src
		}
		b.ByHost[host]++
	}
	return rows.Err()
}

// Stats summarizes the last 60 minutes.
func (s *Store) Stats(now time.Time) Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{ByLevel: map[string]int{}, PerMin: make([]int, 60), TopHosts: []HostCount{}, Any: s.any.Load()}
	hosts := map[string]int{}
	cur := now.Unix() / 60
	for k, b := range s.buckets {
		if k <= cur-60 || k > cur {
			continue
		}
		st.PerMin[59-(cur-k)] = b.Total
		st.Total += b.Total
		for l, n := range b.ByLevel {
			st.ByLevel[l] += n
		}
		for h, n := range b.ByHost {
			hosts[h] += n
		}
	}
	st.Hosts = len(hosts)
	for h, n := range hosts {
		st.TopHosts = append(st.TopHosts, HostCount{h, n})
	}
	sort.Slice(st.TopHosts, func(i, j int) bool { return st.TopHosts[i].Count > st.TopHosts[j].Count })
	if len(st.TopHosts) > 10 {
		st.TopHosts = st.TopHosts[:10]
	}
	return st
}

// Subscribe subscribes to the live log stream; the returned cancel function must be called.
func (s *Store) Subscribe() (chan syslog.Message, func()) {
	c := make(chan syslog.Message, 256)
	s.mu.Lock()
	s.subs[c] = struct{}{}
	s.mu.Unlock()
	return c, func() {
		s.mu.Lock()
		delete(s.subs, c)
		s.mu.Unlock()
	}
}

// Close closes the database after writing queued logs. Later Add calls count as write errors.
func (s *Store) Close() error {
	s.qmu.Lock()
	if s.closed {
		s.qmu.Unlock()
		return nil
	}
	s.closed = true
	close(s.q)
	s.qmu.Unlock()
	<-s.done
	s.stopImproving()
	<-s.improved
	s.flushHealth()
	return errors.Join(s.closeShards(), s.db.Close())
}
