package store

// Searching the history logs. Every way of searching walks one weekly file by descending id and stops once enough
// lines are found; none of them sorts all hits first.
//
//   - Words of three or more characters use the full-text index.
//   - Words of one or two characters are too short for it. The newest lines are compared one by one, and when that does not
//     fill the page the index is asked for its entries that begin with the word.
//   - Lines the index does not hold yet (see indexer.go) are compared one by one, so a line is found as soon as it is stored.
//   - A time range is turned into a range of ids first, see shard.span.

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// LogQuery is the history log query condition; zero values mean unrestricted.
type LogQuery struct {
	From, To time.Time
	Text     string // keyword contained in the original text (case-insensitive)
	Host     string // device name or source IP
	MaxSev   int    // only severity <= MaxSev (0-7); -1 means unrestricted
	Event    string // event ID
	Rule     string // only logs whose recorded matches include this rule name
	BeforeID int64  // paging: only return IDs below it
	Limit    int
}

// LogRow is one log in a query result.
type LogRow struct {
	ID int64 `json:"id"`
	syslog.Message
}

// way is how strictly a text is searched for.
type way int

const (
	exact    way = iota // the text as it stands, in the line
	words               // every word somewhere in the line
	anywhere            // every word somewhere in the line or in what is recorded about the rules it matched
	boolOp              // safe boolean OR/AND/NOT expression over quoted terms
)

// maxSearchTerms bounds how many words a search may combine. Past it
// only the exact phrase is searched for: hundreds of words would
// otherwise become hundreds of LIKE predicates or a giant boolean
// expression, evaluated against every candidate line.
const maxSearchTerms = 32

// waysFor lists the ways to look for a text, strictest first.
func waysFor(text string) []way {
	toks := strings.Fields(text)
	if len(toks) > maxSearchTerms {
		return []way{exact}
	}
	switch {
	case len(toks) == 0:
		return []way{exact}
	case hasLiteralFTSOp(toks):
		if _, ok := parseBoolQuery(toks); ok {
			return []way{exact, boolOp}
		}
		return []way{exact}
	case len(toks) == 1:
		return []way{exact, anywhere}
	}
	// "bgp down" should find "%BGP-5-ADJCHANGE: neighbor ... Down" even though the words are not adjacent in the raw line.
	// A word may only exist in the matched rule's name (e.g. searching a Chinese rule name), recorded in logs.matches.
	return []way{exact, words, anywhere}
}

// QueryLogs queries history logs by condition, newest first.
func (s *Store) QueryLogs(ctx context.Context, q LogQuery) ([]LogRow, error) {
	if q.Limit <= 0 || q.Limit > 5000 {
		q.Limit = 200
	}
	// A latest-first query (no paging cursor, no end time) flushes the write queue
	// first, so a log that just fired an alert is findable instead of hiding in the
	// writer's batching window. Queue only, not rule-health, so polling the log
	// page does not write on every query.
	if q.BeforeID == 0 && q.To.IsZero() && ctx.Err() == nil {
		s.flushQueue()
	}
	// The first way of searching that finds anything decides, for all files and all pages. Deciding for each
	// file or page anew mixed exact hits with loose ones, and an exact search went on with loose hits at its end.
	for _, w := range waysFor(q.Text) {
		out, err := s.queryShards(ctx, q, w)
		if err != nil || len(out) > 0 {
			return out, err
		}
		if q.BeforeID > 0 {
			first := q
			first.BeforeID, first.Limit = 0, 1
			if hits, err := s.queryShards(ctx, first, w); err != nil || len(hits) > 0 {
				return []LogRow{}, err // this was the end of the list
			}
		}
	}
	return []LogRow{}, nil
}

// walkBudget is how many of the newest lines a search for words of one or two characters compares before it asks the index.
// A word that fills the page within them is common, and asking the index how common would take longer.
const walkBudget = 5000

func (s *Store) queryShards(ctx context.Context, q LogQuery, w way) ([]LogRow, error) {
	var from, to int64
	if !q.From.IsZero() {
		from = q.From.UnixMilli()
	}
	if !q.To.IsZero() {
		to = q.To.UnixMilli()
	}
	terms := splitTerms(q.Text, w)
	if from == 0 && (w == anywhere || terms.onlyShort()) {
		// Searches that may have to compare line by line look at the last 24 hours when no start is given.
		from = time.Now().Add(-24 * time.Hour).UnixMilli()
	}
	walk := int64(walkBudget)
	out := []LogRow{}
	// Shards by descending maxID; stop once Limit entries are gathered and later shards all have ids below the Limit-th entry (usually only today's file is queried).
	for _, sh := range s.shardsFor(from, to, q.BeforeID) {
		release, ok := sh.hold()
		if !ok {
			continue
		}
		if len(out) >= q.Limit && s.shardMaxID(sh) <= out[q.Limit-1].ID {
			release()
			break
		}
		rows, err := (&search{ctx: ctx, sh: sh, q: q, way: w, terms: terms, from: from, to: to, walk: &walk}).run()
		release()
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
		sort.SliceStable(out, func(i, j int) bool { return out[i].ID > out[j].ID })
		if len(out) > q.Limit {
			out = out[:q.Limit]
		}
	}
	return out, nil
}

// hasLiteralFTSOp reports whether any token is a literal FTS5 operator.
func hasLiteralFTSOp(toks []string) bool {
	for _, tok := range toks {
		if tok == "OR" || tok == "AND" || tok == "NOT" {
			return true
		}
	}
	return false
}

// boolBranch is one OR-separated conjunction: every pos term must appear and no neg term may appear.
type boolBranch struct {
	pos []string
	neg []string
}

// parseBoolQuery parses tokens containing OR/AND/NOT into disjunctive normal branches.
// Every operand is treated strictly as a literal substring/phrase, never raw FTS5 syntax.
func parseBoolQuery(toks []string) ([]boolBranch, bool) {
	if len(toks) > maxSearchTerms {
		return nil, false
	}
	var branches []boolBranch
	var cur boolBranch
	negNext := false
	expectTerm := true
	for _, tok := range toks {
		switch tok {
		case "OR":
			if expectTerm || len(cur.pos) == 0 {
				return nil, false
			}
			branches = append(branches, cur)
			cur = boolBranch{}
			negNext = false
			expectTerm = true
		case "AND":
			if expectTerm {
				return nil, false
			}
			expectTerm = true
		case "NOT":
			if negNext || len(cur.pos) == 0 {
				return nil, false
			}
			negNext = true
			expectTerm = true
		default:
			if negNext {
				cur.neg = append(cur.neg, tok)
				negNext = false
			} else {
				cur.pos = append(cur.pos, tok)
			}
			expectTerm = false
		}
	}
	if expectTerm || len(cur.pos) == 0 {
		return nil, false
	}
	branches = append(branches, cur)
	return branches, true
}

// addBoolLIKE appends an exact SQL LIKE predicate for branches on l.raw.
func addBoolLIKE(c *conds, branches []boolBranch) {
	var orParts []string
	for _, br := range branches {
		var andParts []string
		for _, t := range br.pos {
			andParts = append(andParts, `l.raw LIKE ? ESCAPE '\'`)
			c.args = append(c.args, "%"+likeEscape(t)+"%")
		}
		for _, t := range br.neg {
			andParts = append(andParts, `l.raw NOT LIKE ? ESCAPE '\'`)
			c.args = append(c.args, "%"+likeEscape(t)+"%")
		}
		orParts = append(orParts, "("+strings.Join(andParts, " AND ")+")")
	}
	c.where = append(c.where, "("+strings.Join(orParts, " OR ")+")")
}

// boolFTSExpr builds an index-backed FTS5 MATCH expression over branches' long (>=3 rune) positive terms.
// It returns needsLIKE=true if any short term or NOT clause still requires SQL LIKE filtering,
// and usable=false if any OR-branch lacks a long positive term (requiring a LIKE scan).
func boolFTSExpr(branches []boolBranch) (expr string, needsLIKE bool, usable bool) {
	var orParts []string
	for _, br := range branches {
		var posLong []string
		for _, t := range br.pos {
			if utf8.RuneCountInString(t) >= 3 {
				posLong = append(posLong, ftsPhrase(t))
			} else {
				needsLIKE = true
			}
		}
		if len(posLong) == 0 {
			return "", true, false
		}
		if len(br.neg) > 0 {
			needsLIKE = true
		}
		orParts = append(orParts, "("+strings.Join(posLong, " AND ")+")")
	}
	return strings.Join(orParts, " OR "), needsLIKE, true
}

// terms are the pieces of text to look for, apart by whether the trigram index can look them up.
type terms struct{ long, short []string }

func (t terms) onlyShort() bool { return len(t.long) == 0 && len(t.short) > 0 }

func splitTerms(text string, w way) (t terms) {
	text = strings.TrimSpace(text)
	all := strings.Fields(text)
	if w == exact {
		all = []string{text}
	}
	for _, x := range all {
		switch n := utf8.RuneCountInString(x); {
		case n >= 3:
			t.long = append(t.long, x)
		case n > 0:
			t.short = append(t.short, x)
		}
	}
	return t
}

// ftsPhrase quotes text for a MATCH expression: inside quotes nothing is an operator.
func ftsPhrase(text string) string { return `"` + strings.ReplaceAll(text, `"`, `""`) + `"` }

// search is one query against one file.
type search struct {
	ctx      context.Context
	sh       *shard
	q        LogQuery
	way      way
	terms    terms
	from, to int64  // Unix milliseconds, 0 = open
	walk     *int64 // lines that may still be compared one by one before the index is asked
	lo, hi   int64  // ids that can be hits, both included
}

// conds is a WHERE clause under construction.
type conds struct {
	where []string
	args  []any
}

func (c *conds) add(cond string, args ...any) {
	c.where, c.args = append(c.where, cond), append(c.args, args...)
}

func (x *search) run() ([]LogRow, error) {
	lo, hi, known, err := x.sh.span(x.ctx, x.from, x.to)
	if err != nil {
		return nil, err
	}
	x.lo, x.hi = lo, hi
	if x.q.BeforeID > 0 {
		x.hi = min(x.hi, x.q.BeforeID-1)
	}
	if x.lo > x.hi {
		return nil, nil
	}
	switch {
	case len(x.terms.long)+len(x.terms.short) > 0:
		return x.text()
	case x.q.Event != "":
		return x.event()
	case x.q.Rule != "":
		return x.rule()
	case x.q.Host != "":
		if known {
			return x.device()
		}
	case x.q.MaxSev >= 0 && x.q.MaxSev < 7:
		if x.sh.severity.Load() {
			return x.severity()
		}
	}
	c := x.filters()
	table := "logs l"
	if known {
		table += " NOT INDEXED" // the range of ids is already narrow: read it backwards and stop at the limit
	}
	return x.rows(table, "l.id", c, x.lo, x.hi, x.q.Limit)
}

// filters are the conditions of the query that do not concern its text.
func (x *search) filters() *conds {
	c := &conds{}
	if x.from > 0 {
		c.add("l.ts >= ?", x.from)
	}
	if x.to > 0 {
		c.add("l.ts < ?", x.to)
	}
	if x.q.Host != "" {
		c.add("(l.host = ? OR l.source = ?)", x.q.Host, x.q.Host)
	}
	if x.q.MaxSev >= 0 && x.q.MaxSev < 7 {
		c.add("l.severity <= ?", x.q.MaxSev)
	}
	if x.q.Rule != "" {
		c.add(ruleMatchCond, x.q.Rule)
	}
	if x.q.Event != "" {
		c.add("e.event = ?", x.q.Event)
	}
	return c
}

// rows reads the hits among the ids lo..hi, newest first. id is the column the driving table is ordered by.
func (x *search) rows(from, id string, c *conds, lo, hi int64, limit int) ([]LogRow, error) {
	if lo > hi {
		return nil, nil
	}
	w := &conds{where: slices.Clone(c.where), args: slices.Clone(c.args)}
	w.add(id+" BETWEEN ? AND ?", lo, hi)
	return scanLogRows(x.ctx, x.sh.db, from, w.where, id, w.args, limit)
}

// contains compares line by line: every term has to be in the line, or in what is recorded about its rules too.
func (x *search) contains(c *conds, ts []string) {
	for _, t := range ts {
		p := "%" + likeEscape(t) + "%"
		if x.way == anywhere {
			c.add(`(l.raw LIKE ? ESCAPE '\' OR l.matches LIKE ? ESCAPE '\')`, p, p)
		} else {
			c.add(`l.raw LIKE ? ESCAPE '\'`, p)
		}
	}
}

func (x *search) text() ([]LogRow, error) {
	table, event := "logs l", ""
	if x.q.Event != "" {
		event = " JOIN log_events e ON e.log_id = l.id"
	}
	indexed := x.sh.indexed.Load()
	if x.way == boolOp {
		branches, ok := parseBoolQuery(strings.Fields(x.q.Text))
		if !ok {
			return nil, nil
		}
		scan := x.filters()
		addBoolLIKE(scan, branches)
		out, err := x.rows(table+event, "l.id", scan, max(x.lo, indexed+1), x.hi, x.q.Limit)
		if err != nil || len(out) >= x.q.Limit {
			return out, err
		}
		hi := min(x.hi, indexed)
		limit := x.q.Limit - len(out)
		expr, needsLIKE, usable := boolFTSExpr(branches)
		if !usable {
			// A branch of only short terms cannot use the index; comparing
			// line by line is capped by the same walk budget as other
			// short-word searches, so one query cannot scan a whole file.
			n := min(*x.walk, hi-x.lo+1)
			if n <= 0 {
				return out, nil
			}
			*x.walk -= n
			more, err := x.rows(table+event, "l.id", scan, hi-n+1, hi, limit)
			return append(out, more...), err
		}
		if x.sh.rules {
			expr = "raw : (" + expr + ")"
		}
		c := x.filters()
		if needsLIKE {
			addBoolLIKE(c, branches)
		}
		c.add("f.raw MATCH ?", expr)
		if x.sh.rules {
			c.where[len(c.where)-1] = "logs_fts MATCH ?"
		}
		more, err := x.rows("logs_fts f JOIN logs l ON l.id = f.rowid"+event, "f.rowid", c, x.lo, hi, limit)
		return append(out, more...), err
	}
	// The lines the index does not hold yet.
	scan := x.filters()
	x.contains(scan, x.terms.long)
	x.contains(scan, x.terms.short)
	out, err := x.rows(table+event, "l.id", scan, max(x.lo, indexed+1), x.hi, x.q.Limit)
	if err != nil || len(out) >= x.q.Limit {
		return out, err
	}
	hi := min(x.hi, indexed)
	limit := x.q.Limit - len(out)

	var match []string
	switch {
	case x.way == anywhere && !x.sh.rules:
		// Older files do not index what is recorded about the rules.
		scan.add("l.matches <> ''")
		if x.sh.matched.Load() {
			table += " INDEXED BY logs_matched"
		}
		more, err := x.rows(table+event, "l.id", scan, x.lo, hi, limit)
		return append(out, more...), err
	case len(x.terms.long) > 0:
		for _, t := range x.terms.long {
			match = append(match, ftsPhrase(t))
		}
	default:
		if n := min(*x.walk, hi-x.lo+1); n > 0 {
			*x.walk -= n
			near, err := x.rows(table+event, "l.id", scan, hi-n+1, hi, limit)
			out = append(out, near...)
			if limit -= len(near); err != nil || limit <= 0 {
				return out, err
			}
			hi -= n
		}
		var how lookup
		if match, how, err = x.beginnings(); err != nil || how == nowhere {
			return out, err
		}
		if how == unknown {
			more, err := x.rows(table+event, "l.id", scan, x.lo, hi, limit)
			return append(out, more...), err
		}
	}
	expr := strings.Join(match, " AND ")
	if x.sh.rules && x.way != anywhere {
		expr = "raw : (" + expr + ")"
	}
	c := x.filters()
	x.contains(c, x.terms.short) // the index only knows how entries begin
	c.add("f.raw MATCH ?", expr)
	if x.sh.rules {
		c.where[len(c.where)-1] = "logs_fts MATCH ?" // a column on the left would limit the search to it
	}
	// Taken in descending order of the index's own rowid, stopping at the limit, without sorting all hits first.
	more, err := x.rows("logs_fts f JOIN logs l ON l.id = f.rowid"+event, "f.rowid", c, x.lo, hi, limit)
	return append(out, more...), err
}

// maxBeginnings limits how many index entries stand for one short word; with more of them comparing the lines is as fast.
const maxBeginnings = 1000

// lookup is what the index can say about words shorter than its entries.
type lookup int

const (
	unknown lookup = iota // nothing: compare line by line
	nowhere               // one of the words is in no line
	listed                // the entries to look for
)

// beginnings turns words of two characters into the index entries of three that begin with them. Newer files end every
// line with a line feed in the index, so a word at the very end has an entry too.
func (x *search) beginnings() (match []string, how lookup, err error) {
	if !x.sh.terms {
		return nil, unknown, nil
	}
	for _, t := range x.terms.short {
		if utf8.RuneCountInString(t) != 2 {
			return nil, unknown, nil
		}
		low := strings.ToLower(t)
		entries, err := x.entries(low)
		if err != nil || len(entries) > maxBeginnings {
			return nil, unknown, err
		}
		if len(entries) == 0 {
			return nil, nowhere, nil
		}
		match = append(match, "("+strings.Join(entries, " OR ")+")")
	}
	return match, listed, nil
}

// entries lists the index entries that begin with a text, quoted for a MATCH expression.
func (x *search) entries(begin string) (out []string, err error) {
	rows, err := x.sh.db.QueryContext(x.ctx, `SELECT term FROM logs_terms WHERE term >= ? AND term < ? LIMIT ?`, begin, begin+string(utf8.MaxRune), maxBeginnings+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var term string
		if err := rows.Scan(&term); err != nil {
			return nil, err
		}
		out = append(out, ftsPhrase(term))
	}
	return out, rows.Err()
}

// event scans backwards by the log_events primary key (event, log_id) and stops at the limit; an IN subquery would first
// materialize every log_id of the event (measured three orders of magnitude slower at 500k rows).
func (x *search) event() ([]LogRow, error) {
	return x.rows("log_events e JOIN logs l ON l.id = e.log_id", "e.log_id", x.filters(), x.lo, x.hi, x.q.Limit)
}

// rule finds the lines a rule matched.
func (x *search) rule() ([]LogRow, error) {
	c := x.filters()
	if x.sh.matched.Load() {
		c.add("l.matches <> ''")
		return x.rows("logs l INDEXED BY logs_matched", "l.id", c, x.lo, x.hi, x.q.Limit)
	}
	if !x.sh.rules || utf8.RuneCountInString(x.q.Rule) < 3 {
		return x.rows("logs l", "l.id", c, x.lo, x.hi, x.q.Limit)
	}
	indexed := x.sh.indexed.Load()
	out, err := x.rows("logs l", "l.id", c, max(x.lo, indexed+1), x.hi, x.q.Limit)
	if err != nil || len(out) >= x.q.Limit {
		return out, err
	}
	c.add("logs_fts MATCH ?", "rules : "+ftsPhrase(x.q.Rule))
	more, err := x.rows("logs_fts f JOIN logs l ON l.id = f.rowid", "f.rowid", c, x.lo, min(x.hi, indexed), x.q.Limit-len(out))
	return append(out, more...), err
}

// device finds the lines of a device, by its name and by its address. Both have an index ordered by time. Time and id go
// together except where the clock stepped back or lines were written out of order, by at most the file's skew: a line
// older than the last one wanted by more than that cannot have a higher id.
func (x *search) device() ([]LogRow, error) {
	var ids []int64
	for _, col := range []string{"host", "source"} {
		c := x.filters()
		c.add("l."+col+" = ?", x.q.Host)
		c.add("l.id BETWEEN ? AND ?", x.lo, x.hi)
		got, err := x.newest("logs l INDEXED BY logs_"+col+"_ts", c)
		if err != nil {
			return nil, err
		}
		ids = append(ids, got...)
	}
	return x.byID(ids)
}

// newest returns the ids of the newest hits, at most the limit, from a table read by descending time.
func (x *search) newest(from string, c *conds) (ids []int64, err error) {
	limit := x.q.Limit
	if limit <= 0 {
		return nil, nil
	}
	rows, err := x.sh.db.QueryContext(x.ctx, `SELECT l.id, l.ts FROM `+from+` WHERE `+strings.Join(c.where, " AND ")+` ORDER BY l.ts DESC`, c.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type hit struct{ id, ts int64 }
	hits := make([]hit, 0, min(limit, 256))
	siftDown := func(i int) {
		for {
			l := 2*i + 1
			if l >= len(hits) {
				return
			}
			s := l
			if r := l + 1; r < len(hits) && hits[r].id < hits[l].id {
				s = r
			}
			if hits[i].id <= hits[s].id {
				return
			}
			hits[i], hits[s] = hits[s], hits[i]
			i = s
		}
	}
	skew := x.sh.skew.Load()
	until := int64(math.MinInt64)
	updateUntil := func() {
		if skew < 0 || len(hits) < limit {
			return
		}
		if u := hits[0].ts - skew; u > until {
			until = u
		}
	}
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.id, &h.ts); err != nil {
			return nil, err
		}
		if h.ts < until {
			break
		}
		if len(hits) < limit {
			hits = append(hits, h)
			if len(hits) == limit {
				for i := len(hits)/2 - 1; i >= 0; i-- {
					siftDown(i)
				}
				updateUntil()
			}
		} else if h.id > hits[0].id {
			hits[0] = h
			siftDown(0)
			updateUntil()
		}
	}
	ids = make([]int64, len(hits))
	for i, h := range hits {
		ids[i] = h.id
	}
	return ids, rows.Err()
}

// severity finds severe lines: the index gives the ids of each severity in order.
func (x *search) severity() ([]LogRow, error) {
	var ids []int64
	for sev := 0; sev <= x.q.MaxSev; sev++ {
		c := x.filters()
		c.add("l.severity = ?", sev)
		c.add("l.id BETWEEN ? AND ?", x.lo, x.hi)
		got, err := x.ids(`logs l INDEXED BY logs_severity`, c)
		if err != nil {
			return nil, err
		}
		ids = append(ids, got...)
	}
	return x.byID(ids)
}

// ids returns the highest ids that meet the conditions, at most the limit.
func (x *search) ids(from string, c *conds) (ids []int64, err error) {
	rows, err := x.sh.db.QueryContext(x.ctx, `SELECT l.id FROM `+from+` WHERE `+strings.Join(c.where, " AND ")+` ORDER BY l.id DESC LIMIT ?`, append(c.args, x.q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// byID reads the newest of these lines, at most the limit.
func (x *search) byID(ids []int64) ([]LogRow, error) {
	slices.Sort(ids)
	ids = slices.Compact(ids)
	ids = ids[max(0, len(ids)-x.q.Limit):]
	if len(ids) == 0 {
		return nil, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	return scanLogRows(x.ctx, x.sh.db, "logs l", []string{"l.id IN (SELECT value FROM json_each(?))"}, "l.id", []any{string(list)}, x.q.Limit)
}

// ruleMatchCond matches logs whose recorded matches contain a rule with exactly
// this name. logs.matches is a JSON array of syslog.RuleMatch, so comparing the
// decoded "rule" field avoids substring hits (e.g. "Port" matching "Port down")
// and treats LIKE wildcards, quotes and backslashes in the name literally.
// Rows without matches (NULL or ”) or with damaged JSON never match.
const ruleMatchCond = `EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(l.matches) AND json_type(l.matches) = 'array' THEN l.matches ELSE '[]' END) j
	WHERE json_extract(j.value, '$.rule') = ?)`

// scanLogRows runs one assembled log query and scans the rows, newest first.
func scanLogRows(ctx context.Context, db *sql.DB, from string, where []string, order string, args []any, limit int) ([]LogRow, error) {
	rows, err := db.QueryContext(ctx, `SELECT l.id,l.ts,l.dev_ts,l.source,l.input,l.host,l.severity,l.vendor,l.module,l.mnemonic,l.message,l.raw,l.fields,l.events,l.known,COALESCE(l.matches,''),COALESCE(l.tail,-1)
		FROM `+from+` WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+` DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogRow{}
	for rows.Next() {
		var r LogRow
		var ts, dts int64
		var fields, events, matches string
		var tail int
		if err := rows.Scan(&r.ID, &ts, &dts, &r.Source, &r.Input, &r.Host, &r.Severity, &r.Vendor, &r.Module, &r.Mnemonic,
			&r.Message.Message, &r.Raw, &fields, &events, &r.Known, &matches, &tail); err != nil {
			return nil, err
		}
		restoreMessage(&r.Message, tail)
		r.Received, r.Time = time.UnixMilli(ts), time.UnixMilli(dts)
		if r.Severity >= 0 && r.Severity < len(syslog.Severity) {
			r.Level = syslog.Severity[r.Severity]
		}
		if fields != "" {
			_ = json.Unmarshal([]byte(fields), &r.Fields) // written by json.Marshal; a damaged value loses only the parsed fields, never the raw line
		}
		if e := strings.Trim(events, ","); e != "" {
			r.Events = strings.Split(e, ",")
		}
		if matches != "" {
			_ = json.Unmarshal([]byte(matches), &r.Matches) // written by json.Marshal; a damaged value loses only the match detail
		}
		r.SetLight()
		out = append(out, r)
	}
	return out, rows.Err()
}

// restoreMessage fills in a message that is not stored because it is the end of the line, see the column tail.
func restoreMessage(m *syslog.Message, tail int) {
	if tail >= 0 && tail <= len(m.Raw) {
		m.Message = m.Raw[tail:]
	}
}
