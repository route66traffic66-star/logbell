package syslog

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/route66traffic66-star/logbell/internal/rematch"
)

// Re is a regex with keyword prefiltering.
//
// What a match must contain is derived from the regex syntax tree: literals, one of several literals, and the order they
// come in. That is checked with strings.Index before the regex runs. Go regexes backtrack at every position for
// multi-branch patterns on long text, and most logs are unrelated to most events, so the prefilter makes event
// recognition an order of magnitude faster. Results are identical to running the regex directly.
type Re struct {
	*regexp.Regexp
	lits  *need // nil means no required literal could be derived; always run the regex
	index int   // its place in eventRes, for those made by rx
}

// need is what a text must contain to be matched at all. Exactly one of the fields is set.
type need struct {
	any []string // one of these literals
	seq []*need  // all of these, each after the one before
	or  []*need  // one of these
}

// end returns where the earliest occurrence of the need in s ends, or -1. Taking what ends first leaves the most room
// for what has to follow, so nothing a regex could match is turned away.
func (n *need) end(s string) int {
	switch {
	case n.seq != nil:
		at := 0
		for _, c := range n.seq {
			e := c.end(s[at:])
			if e < 0 {
				return -1
			}
			at += e
		}
		return at
	case n.or != nil:
		first := -1
		for _, c := range n.or {
			within := s
			if first >= 0 {
				within = s[:first] // only something ending sooner is of interest
			}
			if e := c.end(within); e >= 0 {
				first = e
			}
		}
		return first
	}
	first := -1
	for _, lit := range n.any {
		within := s
		if first >= 0 {
			within = s[:first]
		}
		if at := strings.Index(within, lit); at >= 0 {
			first = at + len(lit)
		}
	}
	return first
}

// in reports whether s has what a match needs.
func (n *need) in(s string) bool { return n == nil || n.end(s) >= 0 }

// badPatterns records built-in regexes that failed to compile; tests require it empty (no crash-prone MustCompile).
var badPatterns []string

// never matches nothing, standing in for a regex that failed to compile.
var never = regexp.MustCompile(`a\A`)

func newRe(p string) *Re {
	re, err := regexp.Compile(p)
	if err != nil {
		badPatterns = append(badPatterns, p+": "+err.Error())
		return &Re{Regexp: never}
	}
	r := &Re{Regexp: re}
	if t, err := syntax.Parse(p, syntax.Perl); err == nil {
		r.lits = required(t.Simplify(), false)
	}
	return r
}

// Pattern is a regex typed by a user, with the same prefilter. Such patterns mostly ignore case, which makes them the slowest part of handling
// a log line: every rule has one and every line is held against all of them. The literals are therefore compared in one case, see Fold.
type Pattern struct {
	*regexp.Regexp
	lits  *need // folded; nil means no required literal could be derived
	insts int   // instructions in its program: how much work one run can be
}

// NewPattern compiles a regex typed by a user.
func NewPattern(p string) (*Pattern, error) {
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	r := &Pattern{Regexp: re}
	if t, err := syntax.Parse(p, syntax.Perl); err == nil {
		t = t.Simplify()
		r.lits = required(t, true)
		if prog, err := syntax.Compile(t); err == nil {
			r.insts = len(prog.Inst)
		}
	}
	return r, nil
}

// Insts returns the size of the pattern's program.
func (p *Pattern) Insts() int { return p.insts }

// Heavy reports whether the pattern is too large for the one-pass set, so it is run by itself on
// every line it is held against. A few are fine; a rule set full of them stalls reception.
func (p *Pattern) Heavy() bool { return p.insts > rematch.MaxInsts }

// MatchFolded is MatchString for a text whose Fold the caller has at hand.
func (p *Pattern) MatchFolded(s, folded string) bool {
	if !p.lits.in(folded) {
		return false
	}
	return p.MatchString(s)
}

// Fold writes a text in one case, the same for all characters a regex takes for equal when it ignores case. Lowercase alone is not enough:
// (?i)s also matches the long s, whose lowercase is itself.
func Fold(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return strings.Map(foldRune, s)
		}
	}
	return strings.ToLower(s)
}

func foldRune(r rune) rune {
	least := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		least = min(least, f)
	}
	if 'A' <= least && least <= 'Z' {
		least += 'a' - 'A'
	}
	return least
}

// prefilterOn exists only for tests to disable, verifying recognition results are identical with it on and off.
var prefilterOn = true

// MatchString prefilters first, then runs the regex.
func (r *Re) MatchString(s string) bool {
	if prefilterOn && !r.lits.in(s) {
		return false
	}
	return r.Regexp.MatchString(s)
}

// required returns what a match of t must contain; nil when nothing can be determined. With fold the literals are for a
// folded text.
func required(t *syntax.Regexp, fold bool) *need {
	switch t.Op {
	case syntax.OpLiteral:
		if fold {
			return &need{any: []string{Fold(string(t.Rune))}}
		}
		if t.Flags&syntax.FoldCase != 0 {
			return nil // only case-sensitive patterns are handled (event regexes are already lowercased)
		}
		return &need{any: []string{string(t.Rune)}}
	case syntax.OpCapture, syntax.OpPlus:
		return required(t.Sub[0], fold)
	case syntax.OpRepeat:
		if t.Min >= 1 {
			return required(t.Sub[0], fold)
		}
	case syntax.OpConcat:
		var all []*need
		for _, c := range t.Sub {
			if n := required(c, fold); n != nil {
				if n.seq != nil {
					all = append(all, n.seq...)
				} else {
					all = append(all, n)
				}
			}
		}
		switch len(all) {
		case 0:
			return nil
		case 1:
			return all[0]
		}
		return &need{seq: all}
	case syntax.OpAlternate:
		var lits []string
		var others []*need
		for _, c := range t.Sub {
			n := required(c, fold)
			switch {
			case n == nil:
				return nil // one branch may match anything, so nothing is required
			case n.any != nil:
				lits = append(lits, n.any...)
			case n.or != nil:
				others = append(others, n.or...)
			default:
				others = append(others, n)
			}
		}
		if others == nil {
			return &need{any: lits}
		}
		if lits != nil {
			others = append(others, &need{any: lits})
		}
		return &need{or: others}
	}
	return nil
}
