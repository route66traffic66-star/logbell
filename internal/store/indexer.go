package store

// The full-text index is by far the most expensive part of storing a line. So the writer stores the lines first and adds
// them to the index afterwards, in steps between the batches: a burst costs only the storing, and the index catches up
// when the senders calm down. Searches compare the lines that wait for it one by one, see search.go. After a crash or a
// stop the index goes on where it was; what it holds is told by its own table of rows.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"sync/atomic"
	"time"
)

const (
	// indexStep is how many lines are added to the index in one transaction. New lines wait for it, so it must stay short.
	indexStep = 2000
	// indexWait is how long a few lines wait for more, so that a quiet network does not write a tiny piece of index every second.
	indexWait = 3 * time.Second
	// busyQueue is the number of queued lines from which on storing goes before indexing.
	busyQueue = queueCap / 8
	// closeIndexing is how long a stop goes on indexing; the rest is done after the next start.
	closeIndexing = 2 * time.Second
)

// indexLag is how many lines may wait for the index. Beyond it indexing
// catches up after every batch even when the queue is full, which slows
// the senders: searching lines that are not indexed compares each of
// them, so the wait must stay bounded, not merely shrink by one step
// per batch while more arrive. A variable so tests can shrink it.
var indexLag = func() *atomic.Int64 { v := &atomic.Int64{}; v.Store(500000); return v }()

// indexRules is what the index holds in its second column: everything recorded about the rules a line matched, except the
// matched words that are in the line itself.
const indexRules = `CASE WHEN l.matches <> '' AND json_valid(l.matches) THEN (
	SELECT group_concat(concat_ws(char(10), j.value->>'rule', j.value->>'mode', j.value->>'severity', j.value->>'push_status', j.value->>'push_detail',
		(SELECT group_concat(k.value, char(10)) FROM json_each(j.value, '$.keywords') k WHERE instr(lower(l.raw), lower(k.value)) = 0)), char(10)) || char(10)
	FROM json_each(l.matches) j) END`

// setMergePolicy makes the full-text index merge its pieces in many small steps. With the default of 4 pieces merging
// dominates the cost of storing, so it starts at 16. crisismerge is the number of pieces at which everything is merged
// at once: at the same 16 it always came first, and storing stood still for the whole of it (38 seconds with two million
// lines in a file). Far above it the small steps keep up and the limit is never reached. hashsize is how much is
// collected in memory before a piece is written; larger pieces need less merging.
func setMergePolicy(db *sql.DB) error {
	for _, set := range []struct {
		name  string
		value int64
	}{{"automerge", 16}, {"crisismerge", 200}, {"hashsize", 4 << 20}} {
		var now sql.NullInt64
		if err := db.QueryRow(`SELECT v FROM logs_fts_config WHERE k = ?`, set.name).Scan(&now); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("cannot read the full-text index settings: %w", err)
		}
		if now.Int64 == set.value {
			continue
		}
		if _, err := db.Exec(`INSERT INTO logs_fts(logs_fts, rank) VALUES(?, ?)`, set.name, set.value); err != nil {
			return fmt.Errorf("cannot set the full-text index merge policy: %w", err)
		}
	}
	return nil
}

// index adds the next lines of a file to its index and returns how many. Called only by the writer goroutine.
//
// The watermark is written in the same transaction as the index entries,
// so a restart resumes exactly where indexing stopped instead of
// guessing from the index's last rowid (which purging the newest lines
// rewinds). Lines the index already holds are skipped, so a watermark
// lost by an older version heals instead of failing for ever.
func (sh *shard) index() (int64, error) {
	from := sh.indexed.Load()
	var to sql.NullInt64
	var n int64
	if err := sh.db.QueryRow(`SELECT MAX(id), COUNT(*) FROM (SELECT id FROM logs WHERE id > ? ORDER BY id LIMIT ?)`, from, indexStep).Scan(&to, &n); err != nil || n == 0 {
		return 0, err
	}
	insert := `INSERT INTO logs_fts(rowid, raw) SELECT l.id, l.raw FROM logs l`
	if sh.rules {
		insert = `INSERT INTO logs_fts(rowid, raw, rules) SELECT l.id, l.raw || char(10), ` + indexRules + ` FROM logs l`
	}
	tx, err := sh.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(insert+` WHERE l.id > ? AND l.id <= ?
		AND NOT EXISTS (SELECT 1 FROM logs_fts_docsize d WHERE d.rowid = l.id) ORDER BY l.id`, from, to.Int64); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO shard_info(name, value) VALUES('indexed', ?)
		ON CONFLICT(name) DO UPDATE SET value = MAX(value, excluded.value)`, to.Int64); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	sh.indexed.Store(to.Int64)
	return n, nil
}

// catchUpIndex indexes until the wait is back within indexLag. One step
// per batch is not enough under load: a batch stores more lines than a
// step indexes, so the wait would grow without bound and every search
// would compare the whole tail line by line.
func (s *Store) catchUpIndex(now time.Time) {
	for s.Unindexed() > indexLag.Load() && s.indexNext(now) {
	}
}

// indexNext does one step of indexing, on the newest file that has lines waiting. more reports that there is more to do.
func (s *Store) indexNext(now time.Time) (more bool) {
	if now.UnixMilli() < s.indexAgain.Load() {
		return false
	}
	waiting := s.unindexed()
	if len(waiting) == 0 {
		return false
	}
	sh := waiting[0]
	release, ok := sh.hold()
	if !ok {
		return len(waiting) > 1 || s.Unindexed() > 0
	}
	n, err := sh.index()
	switch {
	case err != nil:
		release()
		// The lines are stored and searches still find them, so nothing is lost: say so and try again later.
		s.indexAgain.Store(now.Add(time.Minute).UnixMilli())
		if s.registered(sh) {
			s.fail("add logs to the search index "+sh.day, err)
		}
		return false
	case n == 0: // what waited was deleted meanwhile
		sh.indexed.Store(s.shardMaxID(sh))
	}
	release()
	return len(waiting) > 1 || s.Unindexed() > 0
}

// unindexed returns the files with lines that wait for the index, newest first.
func (s *Store) unindexed() []*shard {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	var out []*shard
	for _, sh := range slices.Backward(s.shards) {
		if sh.maxID > sh.indexed.Load() {
			out = append(out, sh)
		}
	}
	return out
}

// Unindexed returns about how many stored logs wait for the search index.
func (s *Store) Unindexed() (n int64) {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	for _, sh := range s.shards {
		if sh.maxID > 0 {
			n += max(0, sh.maxID-max(sh.indexed.Load(), sh.minID-1))
		}
	}
	return n
}

func (s *Store) registered(sh *shard) bool {
	s.shMu.RLock()
	defer s.shMu.RUnlock()
	return slices.Contains(s.shards, sh)
}

// improveAfter leaves the start to more urgent work.
const improveAfter = time.Minute

// improver gives files made by older versions what newer searches need, once after the start and then once an hour, until the store closes.
func (s *Store) improver(ctx context.Context) {
	defer close(s.improved)
	t := time.NewTimer(improveAfter)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.improve(ctx, time.Now())
			t.Reset(time.Hour)
		}
	}
}

// improve finds out the skew of every file that does not know it, and adds the missing indexes to files of past weeks: making an
// index stops writing for a while, and past weeks are not written any more. Their full-text index stays as it is.
func (s *Store) improve(ctx context.Context, now time.Time) {
	week := dayOf(now.UnixMilli())
	for _, sh := range s.shardsFor(0, 0, 0) {
		if sh.day == "" { // from before there were weekly files
			continue
		}
		release, ok := sh.hold()
		if !ok {
			continue
		}
		var err error
		if sh.skew.Load() < 0 {
			err = s.learnSkew(ctx, sh)
		}
		if err == nil && sh.day < week {
			if !sh.severity.Load() {
				if _, err = sh.db.ExecContext(ctx, severityIndex); err == nil {
					sh.severity.Store(true)
				}
			}
			if err == nil && !sh.rules && !sh.matched.Load() {
				if _, err = sh.db.ExecContext(ctx, matchedIndex); err == nil {
					sh.matched.Store(true)
				}
			}
		}
		release()
		if ctx.Err() != nil {
			return
		}
		if err != nil && s.registered(sh) {
			// Searches in this file stay as slow as they were; nothing else depends on it.
			log.Printf("Warning: cannot prepare the logs of the week of %s for faster searching: %v", sh.day, err)
		}
	}
}

// learnSkew reads a file once to find out by how much a line in it can be older than one stored before it.
func (s *Store) learnSkew(ctx context.Context, sh *shard) error {
	const step = 20000
	var last, newest, skew int64
	next := func() (n int, err error) {
		rows, err := sh.db.QueryContext(ctx, `SELECT id, ts FROM logs WHERE id > ? ORDER BY id LIMIT ?`, last, step)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		for ; rows.Next(); n++ {
			var ts int64
			if err := rows.Scan(&last, &ts); err != nil {
				return 0, err
			}
			skew, newest = max(skew, newest-ts), max(newest, ts)
		}
		return n, rows.Err()
	}
	for {
		if n, err := next(); err != nil {
			return err
		} else if n < step {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond): // others want the disk too
		}
	}
	// Lines stored since: from here on insertDay keeps account.
	s.insertMu.Lock()
	defer s.insertMu.Unlock()
	for n := step; n == step; {
		var err error
		if n, err = next(); err != nil {
			return err
		}
	}
	if _, err := sh.db.ExecContext(ctx, setSkew, skew); err != nil {
		return err
	}
	sh.skew.Store(skew)
	return nil
}

const setSkew = `INSERT INTO shard_info(name, value) VALUES('skew', ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value`

// waitingForIndex describes the lines that wait for the index, for the health report; empty when it is up to date.
func (s *Store) waitingForIndex() string {
	if n := s.Unindexed(); n > indexStep {
		return fmt.Sprintf(", %d waiting for the search index", n)
	}
	return ""
}
