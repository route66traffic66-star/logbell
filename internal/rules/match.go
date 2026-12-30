package rules

import (
	"sync"

	"github.com/route66traffic66-star/logbell/internal/rematch"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// line is a log line held against many rules. Its folded text is made when a rule first asks for it.
type line struct {
	*syslog.Message
	folded string
	ready  bool
	v      *verdict // what the one-pass set already settled for the rule being asked; nil outside ruleset.each
}

func (l *line) fold() string {
	if !l.ready {
		l.folded, l.ready = syslog.Fold(l.Raw), true
	}
	return l.folded
}

// verdict is one rule's share of a one-pass result: which of its expressions are known to match
// or not match the raw line, so hitRest does not run them again one by one. A nil pointer or a
// missing entry means the set could not settle it (an oversized expression) and the expression
// itself must run.
type verdict struct {
	matchHit    *bool        // whether the match expression matches
	excludeHit  *bool        // whether the exclude expression matches
	condHit     map[int]bool // raw-field regex conditions, by condition index: whether the regex matches
	condSettled bool         // every condition is in condHit, so the condition list is decided
}

// ruleset is a list of rules with their expressions compiled together, so that one pass over a line tells which rules
// are worth a look, however many there are and however hard their expressions are to run.
//
// The set holds more than the match expressions: excludes, and field conditions that read the
// raw line with a regex, are looked for in the same pass. They used to run rule by rule on every
// candidate line. Conditions on other fields read other text and cannot join; those are bounded
// by the per-rule condition cap in compile.
type ruleset struct {
	rules []*Rule
	set   *rematch.Set // over match, exclude and raw-condition expressions; nil when there are none
	hits  sync.Pool    // *rematch.Hits
	// Positions in the set, per rule; -1 where a rule has no such expression.
	matchAt   []int
	excludeAt []int
	condAt    [][]int // per rule, per condition
}

func newRuleset(rs []*Rule) *ruleset {
	s := &ruleset{rules: rs, matchAt: make([]int, len(rs)), excludeAt: make([]int, len(rs)), condAt: make([][]int, len(rs))}
	var patterns []string
	add := func(p string) int {
		patterns = append(patterns, p)
		return len(patterns) - 1
	}
	for i, r := range rs {
		s.matchAt[i], s.excludeAt[i] = -1, -1
		if r.Match != "" {
			s.matchAt[i] = add(r.Match)
		}
		if r.Exclude != "" {
			s.excludeAt[i] = add(r.Exclude)
		}
		s.condAt[i] = make([]int, len(r.Conds))
		for j := range r.Conds {
			s.condAt[i][j] = -1
			if c := &r.Conds[j]; c.Field == "raw" && (c.Op == "regex" || c.Op == "nregex") {
				s.condAt[i][j] = add(c.Value)
			}
		}
	}
	s.hits.New = func() any { h := make(rematch.Hits, rematch.Words(len(patterns))); return &h }
	if len(patterns) > 0 {
		if set, err := rematch.New(patterns, 0); err == nil { // each expression has compiled before; without a set every rule is looked at
			s.set = set
		}
	}
	return s
}

// verdictOf reads rule i's settled expressions out of a one-pass result.
func (s *ruleset) verdictOf(i int, h rematch.Hits) *verdict {
	r := s.rules[i]
	v := &verdict{}
	if at := s.matchAt[i]; at >= 0 && s.set.Exact(at) {
		hit := h.Has(at)
		v.matchHit = &hit
	}
	if at := s.excludeAt[i]; at >= 0 && s.set.Exact(at) {
		hit := h.Has(at)
		v.excludeHit = &hit
	}
	if len(r.Conds) > 0 {
		v.condSettled = true
		for j := range r.Conds {
			at := s.condAt[i][j]
			if at < 0 || !s.set.Exact(at) {
				v.condSettled = false
				continue
			}
			if v.condHit == nil {
				v.condHit = map[int]bool{}
			}
			v.condHit[j] = h.Has(at)
		}
	}
	return v
}

// decidedNo reports whether the verdict alone proves the rule does not hit, so the rule need not
// be looked at at all. Ratio rules are still looked at: a line that is not a hit counts for them.
func (v *verdict) decidedNo(r *Rule) bool {
	if r.RatioPct > 0 {
		return false
	}
	if (v.matchHit != nil && !*v.matchHit) || (v.excludeHit != nil && *v.excludeHit) {
		return true
	}
	if !v.condSettled || len(r.Conds) == 0 {
		return false
	}
	for j := range r.Conds {
		ok := v.condHit[j]
		if r.Conds[j].Op == "nregex" {
			ok = !ok
		}
		if r.Logic == "any" && ok {
			return false
		}
		if r.Logic != "any" && !ok {
			return true
		}
	}
	return r.Logic == "any"
}

// each calls fn for every rule that may match the line, in order, with the line's verdict for
// that rule in place. Rules the set proves cannot hit are not called, ratio rules aside.
func (s *ruleset) each(l *line, fn func(*Rule)) {
	if s.set == nil {
		for _, r := range s.rules {
			fn(r)
		}
		return
	}
	h := s.hits.Get().(*rematch.Hits)
	clear(*h)
	s.set.Match(l.Raw, *h)
	for i, r := range s.rules {
		v := s.verdictOf(i, *h)
		if v.decidedNo(r) {
			continue
		}
		l.v = v
		fn(r)
		l.v = nil
	}
	s.hits.Put(h)
}
