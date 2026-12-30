package store

// Logs are sharded by week: one file logs/YYYY/MM/YYYY-MM-DD.db per UTC calendar week (7 days from Monday 00:00);
// the file name is that week's Monday date, year/month directories follow the Monday, and inside are the week's logs, full-text index and event table.
// The main DB logbell.db holds alerts, settings data, and logs left by old versions (kept as-is as a "history shard", queried and cleaned as usual).
//
// Why shard: expiring old data = deleting whole files (instant, no DB lock); each file is bounded, so day 500 is as fast as day 1;
// one corrupt file loses only a week (it is set aside, see setAside); backups can copy only the newest weeks. "Week" is the compromise: fewer files open than daily (daily report, source stats and backtest touch at most 2 at once),
// finer cleanup and emergency disk-reclaim granularity than monthly (at most 6 extra days kept after expiry).
//
// Log ids increase globally, never repeating across days or restarts: allocated centrally by the writer goroutine. Queries merge shards by descending id; paging BeforeID is unaffected.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type shard struct {
	day  string // YYYY-MM-DD (UTC); empty means old logs in the main DB
	path string
	db   *sql.DB

	rules, terms      bool         // the full-text index holds what is recorded about the rules, and its entries can be listed (files made by 3.11 and later)
	severity, matched atomic.Bool  // there is an index on severity, on the lines that matched a rule
	indexed           atomic.Int64 // the full-text index holds the lines up to this id
	// skew is by how much a line can be older than one stored before it, in milliseconds: the clock may step back, and lines
	// handled at the same time are not stored in the order they came. -1 = not known yet, see span.
	skew atomic.Int64

	// use pins the shard against concurrent close/removal in dropShardsBefore and closeShards.
	// Lock order: shard.use (if held) before Store.shMu; Store.shMu is never held while acquiring shard.use.
	use     sync.RWMutex
	retired bool // guarded by use

	// the following are guarded by Store.shMu
	minID, maxID int64 // all zero when there are no logs
	minTS, maxTS int64
}

// hold pins the shard while a caller uses sh.db. It returns ok=false once the shard has been retired.
func (sh *shard) hold() (func(), bool) {
	sh.use.RLock()
	if sh.retired {
		sh.use.RUnlock()
		return nil, false
	}
	return sh.use.RUnlock, true
}

var shardName = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})\.db$`)

func shardDSN(path string) string {
	return "file:" + path + "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=cache_size(-16384)&_pragma=temp_store(MEMORY)&_pragma=wal_autocheckpoint(4000)"
}

// dayBounds returns the [start, end) milliseconds of the week starting at a given UTC Monday.
func dayBounds(day string) (int64, int64) {
	t, err := time.Parse("2006-01-02", day)
	if err != nil {
		return 0, 0
	}
	return t.UnixMilli(), t.AddDate(0, 0, 7).UnixMilli()
}

// dayOf returns the Monday date of the UTC calendar week containing a time, i.e. the shard name.
func dayOf(ms int64) string {
	t := time.UnixMilli(ms).UTC()
	return t.AddDate(0, 0, -((int(t.Weekday()) + 6) % 7)).Format("2006-01-02")
}

// shardPath is the file path of one week's shard: logs/<year>/<month>/<Monday date>.db.
func (s *Store) shardPath(day string) string {
	return filepath.Join(s.shDir, day[:4], day[5:7], day+".db")
}

// shardSchema is logSchema as new files have it. Files made by older versions keep what they have; see improve for what they gain.
//
// The index holds every line with a line feed after it, so that a word at its very end is followed by something, and in a
// second column what is recorded about the rules the line matched.
var shardSchema = strings.Replace(logSchema, "fts5(raw, content", "fts5(raw, rules, content", 1) + infoSchema + severityIndex + `;
CREATE VIRTUAL TABLE IF NOT EXISTS logs_terms USING fts5vocab(logs_fts, row);
`

const (
	infoSchema    = `CREATE TABLE IF NOT EXISTS shard_info (name TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;`
	severityIndex = `CREATE INDEX IF NOT EXISTS logs_severity ON logs(severity)`
	matchedIndex  = `CREATE INDEX IF NOT EXISTS logs_matched ON logs(id) WHERE matches <> ''`
)

// openShard opens (creating if needed) one shard file.
func openShard(day, path string) (*shard, error) {
	db, err := openShardDB(path)
	if err != nil {
		return nil, err
	}
	sh := &shard{day: day, path: path, db: db}
	if err := sh.stats(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := sh.look(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return sh, nil
}

// objects returns the SQL of every table and index in a database, by name.
func objects(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`SELECT name, COALESCE(sql, '') FROM sqlite_master`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, sql string
		if err := rows.Scan(&name, &sql); err != nil {
			return nil, err
		}
		out[name] = sql
	}
	return out, rows.Err()
}

func holdsRules(fts string) bool { return strings.Contains(fts, "fts5(raw, rules,") }

// look finds out what the file offers to searches.
func (sh *shard) look() error {
	have, err := objects(sh.db)
	if err != nil {
		return err
	}
	sh.rules = holdsRules(have["logs_fts"])
	_, sh.terms = have["logs_terms"]
	_, severity := have["logs_severity"]
	_, matched := have["logs_matched"]
	sh.severity.Store(severity)
	sh.matched.Store(matched)
	sh.skew.Store(-1)
	if _, ok := have["shard_info"]; ok {
		var skew int64
		if err := sh.db.QueryRow(`SELECT value FROM shard_info WHERE name = 'skew'`).Scan(&skew); err == nil {
			sh.skew.Store(skew)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		// The persisted watermark is exact; the index's last rowid is
		// only a fallback for files written before it was kept, because
		// purging the newest lines rewinds that guess.
		var indexed int64
		if err := sh.db.QueryRow(`SELECT value FROM shard_info WHERE name = 'indexed'`).Scan(&indexed); err == nil {
			sh.indexed.Store(indexed)
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	var indexed sql.NullInt64
	if err := sh.db.QueryRow(`SELECT MAX(id) FROM logs_fts_docsize`).Scan(&indexed); err != nil {
		return err
	}
	sh.indexed.Store(indexed.Int64)
	return nil
}

// span turns a time range (Unix milliseconds, 0 = open) into the lowest and highest id a line in it can have. known is
// false when the file's skew is not known yet; then the range is open.
//
// No line is older than one stored before it by more than skew. So everything stored up to a line older than from-skew
// is older than from, and nothing stored since a line of to+skew or later is older than to.
func (sh *shard) span(ctx context.Context, from, to int64) (lo, hi int64, known bool, err error) {
	hi = math.MaxInt64
	skew := sh.skew.Load()
	if skew < 0 {
		return lo, hi, false, nil
	}
	var id int64
	if from > 0 {
		switch err := sh.db.QueryRowContext(ctx, `SELECT id FROM logs WHERE ts < ? ORDER BY ts DESC LIMIT 1`, from-skew).Scan(&id); {
		case err == nil:
			lo = id + 1
		case !errors.Is(err, sql.ErrNoRows):
			return 0, 0, false, err
		}
	}
	if to > 0 {
		switch err := sh.db.QueryRowContext(ctx, `SELECT id FROM logs WHERE ts >= ? ORDER BY ts LIMIT 1`, to+skew).Scan(&id); {
		case err == nil:
			hi = id - 1
		case !errors.Is(err, sql.ErrNoRows):
			return 0, 0, false, err
		}
	}
	return lo, hi, true, nil
}

// openShardDB opens (creating if needed) the database of one shard file.
func openShardDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", shardDSN(path))
	if err != nil {
		return nil, err
	}
	// Many shards, so each keeps few connections and idle ones are released quickly (old days are almost never queried).
	db.SetMaxOpenConns(3)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(30 * time.Second)
	have, err := objects(db)
	if err == nil {
		init := shardSchema
		switch {
		case have["logs"] == "": // a new file
			init += `INSERT INTO shard_info(name, value) VALUES('skew', 0);`
		case !holdsRules(have["logs_fts"]): // from an older version
			init = logSchema + infoSchema
		}
		_, err = db.Exec(init)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("cannot initialize database shard %s: %w", filepath.Base(path), err), db.Close())
	}
	// Backfill the columns that shards written before them lack (a fresh
	// shard already has them from logSchema; duplicate column is a no-op).
	for _, column := range []string{"matches TEXT", "tail INTEGER"} {
		if err := addColumn(db, `ALTER TABLE logs ADD COLUMN `+column); err != nil {
			return nil, errors.Join(fmt.Errorf("cannot migrate database shard %s: %w", filepath.Base(path), err), db.Close())
		}
	}
	if err := setMergePolicy(db); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	if err := chmodOwnerOnly(path); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return db, nil
}

func (sh *shard) stats() error {
	var a, b, c, d sql.NullInt64
	// Four lookups; asked for together SQLite would read the whole table.
	if err := sh.db.QueryRow(`SELECT (SELECT MIN(id) FROM logs), (SELECT MAX(id) FROM logs), (SELECT MIN(ts) FROM logs), (SELECT MAX(ts) FROM logs)`).Scan(&a, &b, &c, &d); err != nil {
		return err
	}
	sh.minID, sh.maxID, sh.minTS, sh.maxTS = a.Int64, b.Int64, c.Int64, d.Int64
	return nil
}

// loadShards registers, at Open, the old logs in the main DB and every shard under logs/, and computes the next log id.
func (s *Store) loadShards(dir string) error {
	s.shDir = filepath.Join(dir, "logs")
	if err := os.MkdirAll(s.shDir, 0o700); err != nil {
		return err
	}
	legacy := &shard{path: filepath.Join(dir, "logbell.db"), db: s.db}
	if err := legacy.stats(); err != nil {
		return fmt.Errorf("cannot read the range of old logs: %w", err)
	}
	if err := legacy.look(); err != nil {
		return fmt.Errorf("cannot read the index of old logs: %w", err)
	}
	s.shards = nil
	if legacy.maxID > 0 {
		s.shards = append(s.shards, legacy)
	}
	err := filepath.WalkDir(s.shDir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		if strings.Contains(e.Name(), unreadableMark) {
			s.unreadable = append(s.unreadable, p)
			return nil
		}
		m := shardName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil
		}
		sh, err := openShard(m[1], p)
		if damaged(err) {
			return s.setAside(p, err)
		}
		if err != nil {
			return fmt.Errorf("cannot read database shard %s: %w", e.Name(), err)
		}
		s.shards = append(s.shards, sh)
		return nil
	})
	if err != nil {
		return err
	}
	s.sortShards()
	for _, sh := range s.shards {
		if sh.maxID > s.nextID {
			s.nextID = sh.maxID
		}
	}
	// Ids allocated before a purge of every log still count: never reuse.
	var allocated sql.NullInt64
	if err := s.db.QueryRow(`SELECT value FROM store_meta WHERE name = 'next_id'`).Scan(&allocated); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if allocated.Int64 > s.nextID {
		s.nextID = allocated.Int64
	}
	return nil
}

// unreadableMark is in the name of a shard file that was set aside, followed by the time.
const unreadableMark = ".db.unreadable-"

// damaged reports whether an error says that the content of a database file is broken: not a database, or malformed.
// Anything else says nothing about the file: an I/O error can be a disk or a network file system having a bad moment,
// and the week must not be set aside for that.
func damaged(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Code()&0xff == sqlite3.SQLITE_CORRUPT || e.Code()&0xff == sqlite3.SQLITE_NOTADB
}

// setAside renames a shard file that is damaged, so that the other weeks can be read and logs can be received. Nothing
// is deleted; the health check names the file for as long as it is there.
func (s *Store) setAside(path string, why error) error {
	// A name that is taken is never written over: the same second, or a clock put back, must not lose the file
	// that was set aside before.
	base := strings.TrimSuffix(path, ".db") + unreadableMark + time.Now().Format("20060102-150405")
	aside := base
	for n := 2; ; n++ {
		taken := false
		for _, suf := range []string{"", "-wal", "-shm"} {
			if _, err := os.Lstat(aside + suf); err == nil {
				taken = true
			}
		}
		if !taken {
			break
		}
		aside = fmt.Sprintf("%s-%d", base, n)
	}
	// The file itself first: if that fails, nothing has been moved.
	if err := os.Rename(path, aside); err != nil {
		return fmt.Errorf("the database shard %s is damaged (%w) and cannot be set aside: %w", filepath.Base(path), why, err)
	}
	for _, suf := range []string{"-wal", "-shm"} {
		if err := os.Rename(path+suf, aside+suf); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("Critical: %s could not be kept with the damaged shard %s: %v", filepath.Base(path+suf), filepath.Base(aside), err)
		}
	}
	s.unreadable = append(s.unreadable, aside)
	log.Printf("Critical: the logs of the week in %s cannot be read (%v). The file is kept as %s and the other weeks are not affected; the original lines are in the archive", filepath.Base(path), why, aside)
	return nil
}

// Unreadable returns the names of the shard files that were set aside because they are damaged and are still there.
func (s *Store) Unreadable() []string {
	var out []string
	for _, p := range s.unreadable {
		if _, err := os.Stat(p); err == nil && !strings.HasSuffix(p, "-wal") && !strings.HasSuffix(p, "-shm") {
			out = append(out, filepath.Base(p))
		}
	}
	return out
}

// sortShards: old logs first, then ascending by date. The caller holds the shMu write lock (or is not yet concurrent).
func (s *Store) sortShards() {
	sort.SliceStable(s.shards, func(i, j int) bool { return s.shards[i].day < s.shards[j].day })
}

// shardForDay returns the shard for a day, creating it if absent. Called only by the writer goroutine.
func (s *Store) shardForDay(day string) (*shard, error) {
	for {
		s.shMu.RLock()
		for _, sh := range s.shards {
			if sh.day == day {
				s.shMu.RUnlock()
				return sh, nil
			}
		}
		wait := s.retiring[day]
		s.shMu.RUnlock()
		if wait == nil {
			break
		}
		// This day's old file is being deleted; creating the new shard at
		// the same path now would let the deletion remove it. The holders
		// the deletion waits for never wait for the writer, so this ends.
		<-wait
	}
	p := s.shardPath(day)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	sh, err := openShard(day, p)
	if err != nil {
		return nil, err
	}
	s.shMu.Lock()
	s.shards = append(s.shards, sh)
	s.sortShards()
	s.shMu.Unlock()
	return sh, nil
}

// shardsFor returns shards that may hold logs in [from, to) with id below before, by descending maxID (newest first).
// from/to of 0 means unbounded; before <= 0 means unbounded.
func (s *Store) shardsFor(from, to, before int64) []*shard {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	var out []*shard
	for _, sh := range s.shards {
		if sh.maxID == 0 && sh.day == "" {
			continue
		}
		lo, hi := sh.minTS, sh.maxTS+1
		if sh.day != "" {
			// The file name gives the week its lines were received in;
			// union it with the times actually held, so a line that
			// landed in another week's file (restored, or the clock was
			// elsewhere) is still found by a time-range search.
			dayLo, dayHi := dayBounds(sh.day)
			lo, hi = min(lo, dayLo), max(hi, dayHi)
			if sh.maxID == 0 {
				lo, hi = dayLo, dayHi
			}
		}
		if (to > 0 && lo >= to) || (from > 0 && hi <= from) {
			continue
		}
		if before > 0 && sh.minID != 0 && sh.minID >= before {
			continue
		}
		out = append(out, sh)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].maxID > out[j].maxID })
	return out
}

// shardMaxID reads a shard's maxID under the lock that guards it: the writer
// updates it via noteRange while queries run, so a bare read races.
func (s *Store) shardMaxID(sh *shard) int64 {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	return sh.maxID
}

// shardsAsc is like shardsFor but oldest to newest (for scanning).
func (s *Store) shardsAsc(from, to int64) []*shard {
	out := s.shardsFor(from, to, 0)
	sort.SliceStable(out, func(i, j int) bool { return out[i].day < out[j].day })
	return out
}

// noteRange updates a shard id/time range after a batch of logs is written successfully.
func (s *Store) noteRange(sh *shard, minID, maxID, minTS, maxTS int64) {
	s.shMu.Lock()
	if sh.minID == 0 || minID < sh.minID {
		sh.minID = minID
	}
	if maxID > sh.maxID {
		sh.maxID = maxID
	}
	if sh.minTS == 0 || minTS < sh.minTS {
		sh.minTS = minTS
	}
	if maxTS > sh.maxTS {
		sh.maxTS = maxTS
	}
	s.shMu.Unlock()
}

// closeShards closes all shards (the caller closes the main DB).
func (s *Store) closeShards() error {
	s.shMu.Lock()
	shards := s.shards
	s.shards = nil
	s.shMu.Unlock()
	var errs []error
	for _, sh := range shards {
		if sh.day != "" {
			sh.use.Lock()
			if !sh.retired {
				sh.retired = true
				errs = append(errs, sh.db.Close())
			}
			sh.use.Unlock()
		}
	}
	return errors.Join(errs...)
}

// dropShardsBefore deletes shard files whose whole day is before cut (milliseconds), returning the number of days deleted.
func (s *Store) dropShardsBefore(cut int64) int {
	// A file is deleted whole only when everything in it is expired.
	// The file name says which week its lines were received in, but a
	// restored file or a clock that was elsewhere can put an unexpired
	// line in an old week's file; that file stays, and purgeBefore
	// deletes its expired rows exactly instead.
	s.shMu.RLock()
	candidates := slices.Clone(s.shards)
	s.shMu.RUnlock()
	expired := map[*shard]bool{}
	for _, sh := range candidates {
		if sh.day == "" {
			continue
		}
		if _, end := dayBounds(sh.day); end > cut {
			continue
		}
		release, ok := sh.hold()
		if !ok {
			continue
		}
		var newest sql.NullInt64
		err := sh.db.QueryRow(`SELECT MAX(ts) FROM logs`).Scan(&newest)
		release()
		if err != nil {
			s.note("check expired shard "+sh.day, err)
			continue
		}
		if newest.Valid {
			s.shMu.Lock()
			sh.maxTS = max(sh.maxTS, newest.Int64)
			s.shMu.Unlock()
		}
		if !newest.Valid || newest.Int64 < cut {
			expired[sh] = true
		}
	}
	s.shMu.Lock()
	var keep, drop []*shard
	for _, sh := range s.shards {
		if expired[sh] {
			drop = append(drop, sh)
			continue
		}
		keep = append(keep, sh)
	}
	s.shards = keep
	// Register the deletions before releasing shMu: from here until the
	// files are gone, shardForDay for one of these days waits instead of
	// recreating the file at the path about to be removed.
	done := make(map[string]chan struct{}, len(drop))
	if len(drop) > 0 && s.retiring == nil {
		s.retiring = map[string]chan struct{}{}
	}
	for _, sh := range drop {
		done[sh.day] = make(chan struct{})
		s.retiring[sh.day] = done[sh.day]
	}
	s.shMu.Unlock()
	for _, sh := range drop {
		sh.use.Lock()
		if !sh.retired {
			sh.retired = true
			s.note("close expired shard "+sh.day, sh.db.Close())
			for _, suf := range []string{"", "-wal", "-shm"} {
				// A file that stays behind keeps taking disk space past the retention period: say so.
				if err := os.Remove(sh.path + suf); err != nil && !errors.Is(err, fs.ErrNotExist) {
					s.note("delete expired shard "+sh.day, err)
				}
			}
		}
		sh.use.Unlock()
	}
	if len(drop) > 0 { // remove month/year directories emptied by the deletion too
		for _, y := range readDirs(s.shDir) {
			for _, m := range readDirs(y) {
				_ = os.Remove(m) // failing when non-empty is exactly what is wanted
			}
			_ = os.Remove(y) // likewise
		}
	}
	// Only now may a waiting shardForDay recreate one of these days: the
	// tidy above would otherwise remove the directory it just made.
	s.shMu.Lock()
	for _, sh := range drop {
		if s.retiring[sh.day] == done[sh.day] {
			delete(s.retiring, sh.day)
		}
	}
	s.shMu.Unlock()
	for _, sh := range drop {
		close(done[sh.day])
	}
	return len(drop)
}

func readDirs(dir string) []string {
	ents, _ := os.ReadDir(dir) // only used to tidy empty directories; an unreadable one is simply left alone
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

// hasLogs reports whether any log has ever existed.
func (s *Store) hasLogs() bool {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	for _, sh := range s.shards {
		if sh.maxID > 0 {
			return true
		}
	}
	return false
}
