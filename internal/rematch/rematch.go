// Package rematch tells which of many regular expressions match a text, in one pass over the text.
//
// Go's regexp package runs one expression at a time and simulates it step by step, so a line held against 300 rules
// is read 300 times. Here the expressions are compiled into one automaton whose states are worked out when a text
// first needs them, and kept: after a short while a character costs one table lookup, however many expressions there
// are. The automaton is built from the programs regexp itself uses (regexp/syntax) and gives the same answers.
//
// Expressions that together need too many states are split into several automata. One that needs too many all by
// itself is left to the caller.
package rematch

import (
	"fmt"
	"regexp/syntax"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	// DefaultMemory is roughly what the tables of a set may take, all of them together.
	DefaultMemory = 8 << 20
	// MaxInsts is the size from which a single expression is left to the caller, such as one with \d{1000}.
	// The caller runs such an expression itself on every text, so how many there are matters; see Left.
	MaxInsts = 4000
	// groupInsts limits the expressions that share an automaton at first.
	groupInsts = 20000
	// maxGroups limits the automata, and with them both the memory and the passes over a text.
	maxGroups = 32
)

// Hits is a set of expressions, by their position in the list given to New.
type Hits []uint64

// Words is the length of a Hits for n expressions.
func Words(n int) int { return (n + 63) >> 6 }

// Has reports whether expression i is in the set.
func (h Hits) Has(i int) bool { return h[i>>6]&(1<<(i&63)) != 0 }

func (h Hits) add(i int) { h[i>>6] |= 1 << (i & 63) }

// Set is a list of expressions to look for together. It is safe for concurrent use.
type Set struct {
	n      int
	memory int
	parts  atomic.Pointer[parts]
	mu     sync.Mutex // held while parts is replaced
}

type parts struct {
	groups  []*group
	left    []int // what the set could not take
	leftSet map[int]bool
}

func (p *parts) settle() {
	p.leftSet = make(map[int]bool, len(p.left))
	for _, i := range p.left {
		p.leftSet[i] = true
	}
}

// New compiles the expressions, in the syntax of package regexp. An empty one never matches. memory limits the
// tables; 0 means DefaultMemory.
func New(patterns []string, memory int) (*Set, error) {
	if memory <= 0 {
		memory = DefaultMemory
	}
	s := &Set{n: len(patterns), memory: memory}
	var p parts
	var members []member
	total := 0
	for i, x := range patterns {
		if x == "" {
			continue
		}
		re, err := syntax.Parse(x, syntax.Perl)
		if err != nil {
			return nil, fmt.Errorf("expression %d: %w", i, err)
		}
		prog, err := syntax.Compile(re.Simplify())
		if err != nil {
			return nil, fmt.Errorf("expression %d: %w", i, err)
		}
		if len(prog.Inst) > MaxInsts {
			p.left = append(p.left, i)
			continue
		}
		members = append(members, member{i, prog})
		total += len(prog.Inst)
	}
	// Cap the number of automata from the start, not only when splitting: every group is a pass over
	// every text, and each table has a floor size, so a thousand large expressions in two hundred
	// groups would break both the time and the memory the set promises. Larger groups share more
	// states; one that turns out poor is split, down to the same cap.
	budget := max(groupInsts, (total+maxGroups-1)/maxGroups)
	var lists [][]member
	size := budget
	for _, m := range members {
		if size += len(m.prog.Inst); size > budget {
			lists, size = append(lists, nil), len(m.prog.Inst)
		}
		lists[len(lists)-1] = append(lists[len(lists)-1], m)
	}
	for _, l := range lists {
		p.groups = append(p.groups, newGroup(l, memory/len(lists)))
	}
	p.settle()
	s.parts.Store(&p)
	return s, nil
}

// Len is the number of expressions given to New.
func (s *Set) Len() int { return s.n }

// Left returns the expressions the set could not take. Match reports them for every text, and the caller has to look
// for itself.
func (s *Set) Left() []int { return s.parts.Load().left }

// Exact reports whether a hit of expression i can be taken as it is: false for those in Left.
func (s *Set) Exact(i int) bool { return !s.parts.Load().leftSet[i] }

// Match adds to into, which must be Words(s.Len()) long, every expression that matches the text.
func (s *Set) Match(text string, into Hits) {
	p := s.parts.Load()
	for _, i := range p.left {
		into.add(i)
	}
	for _, g := range p.groups {
		if !g.match(text, into) {
			s.split(g)
		}
	}
}

// split takes a group apart that throws its table away faster than it is of use.
func (s *Set) split(g *group) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.parts.Load()
	at := slices.Index(old.groups, g)
	if at < 0 { // another goroutine did it
		return
	}
	if len(old.groups) >= maxGroups && len(g.members) > 1 {
		// No room to split, and leaving the whole group to the caller would put every one of its
		// expressions back on every text. Keep the automaton, tables resetting as they fill, and
		// stop asking: settled groups no longer report themselves poor.
		g.settled.Store(true)
		return
	}
	p := parts{groups: slices.Delete(slices.Clone(old.groups), at, at+1), left: old.left}
	if len(g.members) == 1 {
		p.left = slices.Clone(p.left)
		for _, m := range g.members {
			p.left = append(p.left, m.index)
		}
	} else {
		// Every other one, not the first and the second half: neighbours in a list are often alike and share states,
		// and it is the unlike ones that multiply each other's.
		var half [2][]member
		for i, m := range g.members {
			half[i&1] = append(half[i&1], m)
		}
		share := s.memory / (len(p.groups) + 2)
		p.groups = append(p.groups, newGroup(half[0], share), newGroup(half[1], share))
	}
	p.settle()
	s.parts.Store(&p)
}
