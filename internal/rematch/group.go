package rematch

import (
	"encoding/binary"
	"math/rand/v2"
	"regexp/syntax"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

const (
	pageStates = 256
	minStates  = 2 * pageStates
	// worthwhile is how many characters a state has to serve on average. A group that fills a table with less than
	// that, twice in a row, is split.
	worthwhile = 10
)

type member struct {
	index int // in the list given to New
	prog  *syntax.Prog
}

// What came before a position decides whether ^, \A or \b can hold there.
const (
	atStart = iota // nothing
	afterLine
	afterWord
	afterOther
	befores
)

// group is one automaton for several expressions. Its program is theirs, one after the other.
//
// A state is the set of instructions that wait for the next character, as in any subset construction. The first
// instructions of every expression are in every state, because a match can begin anywhere; they are kept once for the
// whole group (starts) and only the rest is part of a state.
type group struct {
	members []member
	insts   []syntax.Inst // Out and Arg are positions in here; Arg of a match is the member's index

	ascii  [utf8.RuneSelf]uint16 // the class of each character
	bounds []rune                // beyond ASCII: the first rune of each range of runes of one class
	wide   []uint16              // and its class
	reps   []rune                // one rune of each class
	line   int                   // the class of \n

	max   int // states of one table
	table atomic.Pointer[table]

	mu      sync.Mutex // held while a table grows; guards everything below
	seen    []uint32   // the round in which an instruction was last looked at
	round   uint32
	stack   []uint32
	key     []byte
	starts  [befores]startSet
	poor    bool // the table before was not worth its while
	settled atomic.Bool
}

type startSet struct {
	insts []uint32
	has   []uint64 // the same as a bit set
	match []int    // expressions that match the empty text here
	end   []int    // expressions that match here if the text ends
	next  []*step  // what the instructions lead to, by class
}

// step is what a set of instructions leads to with one character.
type step struct {
	insts []uint32
	match []int
}

// table holds the states worked out so far. What is in it does not change; it grows until it is full, and then another
// one begins.
type table struct {
	pages []*page // room for all of them; filled one by one
	known map[string]uint32
	n     int
	begin uint32
	read  atomic.Int64 // characters
}

type page struct {
	next  []uint32 // by state and class: the next state, 0 when it is not worked out yet
	state [pageStates]state
}

// hit marks a next state in which something has matched.
const hit = 1 << 31

type state struct {
	before uint8
	insts  []uint32 // sorted
	match  []int    // what had matched when this state was entered
	end    []int    // what matches if the text ends here
}

func newGroup(members []member, memory int) *group {
	g := &group{members: members}
	var starts []uint32
	for _, m := range members {
		off := uint32(len(g.insts))
		for _, in := range m.prog.Inst {
			in.Out += off
			switch in.Op {
			case syntax.InstAlt, syntax.InstAltMatch:
				in.Arg += off
			case syntax.InstMatch:
				in.Arg = uint32(m.index)
			}
			g.insts = append(g.insts, in)
		}
		starts = append(starts, off+uint32(m.prog.Start))
	}
	g.classify()
	g.max = max(minStates, memory/(4*len(g.reps)+400))
	g.seen = make([]uint32, len(g.insts))
	for before := range g.starts {
		s := &g.starts[before]
		g.round++
		for _, pc := range starts {
			g.follow(pc, uint8(before), 0, false, &s.insts, &s.match)
		}
		s.has = make([]uint64, len(g.insts)/64+1)
		for _, pc := range s.insts {
			s.has[pc>>6] |= 1 << (pc & 63)
		}
		s.next = make([]*step, len(g.reps))
		s.end = g.ending(s.insts, uint8(before))
	}
	g.table.Store(g.newTable())
	return g
}

// classify divides all characters into classes that no instruction and no condition tells apart.
func (g *group) classify() {
	type span struct{ lo, hi rune }
	var spans [][]span // of one instruction each
	spans = append(spans, []span{{'\n', '\n'}}, []span{{'0', '9'}, {'A', 'Z'}, {'_', '_'}, {'a', 'z'}})
	for i := range g.insts {
		in := &g.insts[i]
		if in.Op != syntax.InstRune && in.Op != syntax.InstRune1 {
			continue
		}
		var l []span
		if len(in.Rune) == 1 {
			r := in.Rune[0]
			l = append(l, span{r, r})
			if syntax.Flags(in.Arg)&syntax.FoldCase != 0 {
				for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
					l = append(l, span{f, f})
				}
			}
		}
		for j := 0; j+1 < len(in.Rune); j += 2 {
			l = append(l, span{in.Rune[j], in.Rune[j+1]})
		}
		spans = append(spans, l)
	}
	cut := map[rune]bool{0: true}
	for _, l := range spans {
		for _, s := range l {
			cut[s.lo], cut[s.hi+1] = true, true
		}
	}
	delete(cut, unicode.MaxRune+1)
	for r := range cut {
		g.bounds = append(g.bounds, r)
	}
	slices.Sort(g.bounds)
	// Every instruction has a random number. Ranges that the same instructions accept end up with the same sum of them,
	// and become one class.
	random := rand.New(rand.NewPCG(1, 2))
	marks := make([]uint64, len(g.bounds)+1)
	for _, l := range spans {
		key := random.Uint64()
		for _, s := range l {
			marks[g.rangeOf(s.lo)] += key
			marks[g.rangeOf(s.hi)+1] -= key
		}
	}
	classes := map[uint64]uint16{}
	var sum uint64
	for i, r := range g.bounds {
		sum += marks[i]
		c, ok := classes[sum]
		if !ok {
			c = uint16(len(g.reps))
			classes[sum] = c
			g.reps = append(g.reps, r)
		}
		g.wide = append(g.wide, c)
	}
	for r := range g.ascii {
		g.ascii[r] = g.wide[g.rangeOf(rune(r))]
	}
	g.line = int(g.ascii['\n'])
}

// rangeOf returns the position of the range a rune is in.
func (g *group) rangeOf(r rune) int {
	return sort.Search(len(g.bounds), func(i int) bool { return g.bounds[i] > r }) - 1
}

func isWord(r rune) bool { return syntax.IsWordChar(r) }

// follow adds the instructions pc leads to without reading a character, and the expressions that match on the way.
// While the next character is not known (decided is false), a condition such as \b is added as it is, unless what
// came before rules it out already. Once it is known, holds has all conditions that are met.
func (g *group) follow(pc uint32, before uint8, holds syntax.EmptyOp, decided bool, insts *[]uint32, match *[]int) {
	stack := append(g.stack[:0], pc)
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if g.seen[pc] == g.round {
			continue
		}
		g.seen[pc] = g.round
		switch in := &g.insts[pc]; in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, in.Arg, in.Out)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, in.Out)
		case syntax.InstMatch:
			*match = append(*match, int(in.Arg))
		case syntax.InstEmptyWidth:
			op := syntax.EmptyOp(in.Arg)
			switch {
			case decided:
				if op&^holds == 0 {
					stack = append(stack, in.Out)
				}
			case op&syntax.EmptyBeginText != 0 && before != atStart, op&syntax.EmptyBeginLine != 0 && before != atStart && before != afterLine:
			default:
				*insts = append(*insts, pc)
			}
		case syntax.InstFail:
		default:
			*insts = append(*insts, pc)
		}
	}
	g.stack = stack
}

// conditions returns what holds between what came before and a next character that is, or is not, part of a word.
func conditions(before uint8, nextIsWord bool) syntax.EmptyOp {
	var op syntax.EmptyOp
	switch before {
	case atStart:
		op = syntax.EmptyBeginText | syntax.EmptyBeginLine
	case afterLine:
		op = syntax.EmptyBeginLine
	}
	if (before == afterWord) != nextIsWord {
		return op | syntax.EmptyWordBoundary
	}
	return op | syntax.EmptyNoWordBoundary
}

// decide resolves the conditions among insts and returns the instructions that wait for a character.
func (g *group) decide(insts []uint32, before uint8, holds syntax.EmptyOp, match *[]int) []uint32 {
	g.round++
	ready := make([]uint32, 0, len(insts))
	for _, pc := range insts {
		g.follow(pc, before, holds, true, &ready, match)
	}
	return ready
}

func (g *group) ending(insts []uint32, before uint8) []int {
	var match []int
	g.decide(insts, before, conditions(before, false)|syntax.EmptyEndText|syntax.EmptyEndLine, &match)
	return match
}

func (g *group) after(class int) uint8 {
	switch r := g.reps[class]; {
	case class == g.line:
		return afterLine
	case isWord(r):
		return afterWord
	}
	return afterOther
}

// step works out what insts lead to with a character of a class.
func (g *group) step(insts []uint32, before uint8, class int) step {
	r, next := g.reps[class], g.after(class)
	holds := conditions(before, isWord(r))
	if class == g.line {
		holds |= syntax.EmptyEndLine
	}
	var out step
	ready := g.decide(insts, before, holds, &out.match)
	g.round++
	for _, pc := range ready {
		if g.insts[pc].MatchRune(r) {
			g.follow(g.insts[pc].Out, next, 0, false, &out.insts, &out.match)
		}
	}
	return out
}

func (g *group) newTable() *table {
	t := &table{pages: make([]*page, g.max/pageStates+1), known: map[string]uint32{}}
	t.n = 1 // 0 means not worked out
	t.pages[0] = g.newPage()
	t.begin = g.intern(t, atStart, nil, g.starts[atStart].match) &^ hit
	return t
}

func (g *group) newPage() *page { return &page{next: make([]uint32, pageStates*len(g.reps))} }

// intern returns the number of a state in t, adding it if it is new. The caller has made sure there is room.
func (g *group) intern(t *table, before uint8, insts []uint32, match []int) uint32 {
	slices.Sort(insts)
	slices.Sort(match)
	insts, match = slices.Compact(insts), slices.Compact(match)
	key := append(g.key[:0], before)
	for _, pc := range insts {
		key = binary.LittleEndian.AppendUint32(key, pc)
	}
	key = binary.LittleEndian.AppendUint32(key, 1<<32-1)
	for _, m := range match {
		key = binary.LittleEndian.AppendUint32(key, uint32(m))
	}
	g.key = key
	if n, ok := t.known[string(key)]; ok {
		return n
	}
	n := uint32(t.n)
	t.n++
	p := t.pages[n/pageStates]
	if p == nil {
		p = g.newPage()
		t.pages[n/pageStates] = p
	}
	end := slices.Concat(g.starts[before].end, g.ending(insts, before))
	p.state[n%pageStates] = state{before, slices.Clone(insts), slices.Clone(match), end}
	if len(match) > 0 {
		n |= hit
	}
	t.known[string(key)] = n
	return n
}

// advance works out the state that follows from another one, or finds that somebody else did. The table may be a new
// one afterwards; ok is false when that happens too often.
func (g *group) advance(t *table, from uint32, class int) (now *table, to uint32, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ok = true
	p := t.pages[from/pageStates]
	cell := &p.next[int(from%pageStates)*len(g.reps)+class]
	if to := atomic.LoadUint32(cell); to != 0 {
		return t, to, true
	}
	st := &p.state[from%pageStates]
	now = g.table.Load()
	if now.n > g.max {
		poor := now.read.Load() < worthwhile*int64(now.n)
		ok = !poor || !g.poor
		g.poor = poor
		now = g.newTable()
		g.table.Store(now)
	}
	s := &g.starts[st.before]
	if s.next[class] == nil {
		x := g.step(s.insts, st.before, class)
		s.next[class] = &x
	}
	out := g.step(st.insts, st.before, class)
	next := g.after(class)
	always := g.starts[next].has
	insts := slices.DeleteFunc(slices.Concat(out.insts, s.next[class].insts), func(pc uint32) bool { return always[pc>>6]&(1<<(pc&63)) != 0 })
	to = g.intern(now, next, insts, slices.Concat(out.match, s.next[class].match))
	if now == t {
		atomic.StoreUint32(cell, to)
	}
	return now, to, ok
}

// match adds the expressions that match the text. It returns false when the group should be split.
func (g *group) match(text string, into Hits) bool {
	t, good := g.table.Load(), true
	first, classes := t, len(g.reps)
	at := t.begin
	st := &t.pages[at/pageStates].state[at%pageStates]
	for _, m := range st.match {
		into.add(m)
	}
	for i := 0; i < len(text); {
		var class int
		if b := text[i]; b < utf8.RuneSelf {
			class = int(g.ascii[b])
			i++
		} else {
			r, w := utf8.DecodeRuneInString(text[i:])
			class = int(g.wide[g.rangeOf(r)])
			i += w
		}
		p := t.pages[at/pageStates]
		to := atomic.LoadUint32(&p.next[int(at%pageStates)*classes+class])
		if to == 0 {
			var ok bool
			t, to, ok = g.advance(t, at, class)
			good = good && ok
		}
		at = to &^ hit
		if to&hit != 0 {
			for _, m := range t.pages[at/pageStates].state[at%pageStates].match {
				into.add(m)
			}
		}
	}
	for _, m := range t.pages[at/pageStates].state[at%pageStates].end {
		into.add(m)
	}
	first.read.Add(int64(len(text)))
	return good || g.settled.Load()
}
