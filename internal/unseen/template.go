package unseen

import (
	"strings"

	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// Of a log only the wording counts: "parity error on chip 3" and "parity error on chip 7" are the same kind. What differs
// from one log to the next is taken out: words with a digit in them, and the values of key=value pairs. What is left is read
// word by word, so that the identity of a log costs one pass over its text and no memory.

const (
	slot     = "*"  // stands in a wording for what differs
	maxWords = 48   // a longer log is known by its beginning
	maxText  = 1024 // bytes of the log that are read
)

// wordKeys are the keys whose value is the message itself or says what kind it is. Of every other pair only the key counts.
var wordKeys = []string{"msg", "message", "desc", "description", "reason", "error", "err", "event", "type", "subtype", "logdesc",
	"status", "state", "action", "result"}

func isWordKey(head string) bool {
	i := len(head)
	for i > 0 && letter(head[i-1]) {
		i--
	}
	for _, k := range wordKeys {
		if len(k) == len(head)-i && strings.EqualFold(k, head[i:]) {
			return true
		}
	}
	return false
}

// What ends a word. Inside a word that has a digit in it more characters do: of "asic0:parity" the second half counts.
const (
	ends  = 1
	parts = 2
)

var breaks = func() (b [256]uint8) {
	for _, c := range []byte(" \t\r\n,;\"") {
		b[c] = ends
	}
	for _, c := range []byte(":/()[]{}<>|=") {
		b[c] = parts
	}
	return b
}()

func letter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' }

// words reads the words of a wording out of a log text.
type words struct {
	rest  string
	mixed int // how much of rest still belongs to a word with a digit in it
	n     int
	after bool // the word before was a slot: several in a row are one, so a list may be of any length
}

func readWords(text string) words { return words{rest: text[:min(len(text), maxText)]} }

// next returns the next word. With value a slot follows it: head is then empty, or the "key=" of a pair.
func (w *words) next() (head string, value, ok bool) {
	for w.n < maxWords {
		if w.mixed > 0 {
			if head, value = w.part(); head != "" || value {
				return head, value, true
			}
			continue
		}
		i := 0
		for i < len(w.rest) && breaks[w.rest[i]] == ends {
			i++
		}
		w.rest = w.rest[i:]
		j, digit, eq := 0, false, 0
		for ; j < len(w.rest) && breaks[w.rest[j]] != ends; j++ {
			switch c := w.rest[j]; {
			case '0' <= c && c <= '9':
				digit = true
			case c == '=' && eq == 0:
				eq = j
			}
		}
		if j == 0 {
			if w.rest == "" {
				return "", false, false
			}
			continue
		}
		if eq > 0 && pairKey(w.rest[:eq]) {
			head, w.rest, w.after = w.rest[:eq+1], w.rest[eq+1:], false
			w.n++
			if isWordKey(head[:eq]) {
				return head, false, true // its value is read as words
			}
			w.rest = afterValue(w.rest)
			return head, true, true
		}
		if digit || w.rest[:j] == slot {
			w.mixed = j
			continue
		}
		head, w.rest, w.after = w.rest[:j], w.rest[j:], false
		w.n++
		return head, false, true
	}
	return "", false, false
}

// part reads on in a word that has a digit in it.
func (w *words) part() (head string, value bool) {
	i := 0
	for i < w.mixed && breaks[w.rest[i]] != 0 {
		i++
	}
	j, digit, hex := i, false, true
	for ; j < w.mixed && breaks[w.rest[j]] == 0; j++ {
		c := w.rest[j] | 0x20
		digit = digit || '0' <= w.rest[j] && w.rest[j] <= '9'
		hex = hex && !('g' <= c && c <= 'z')
	}
	head = w.rest[i:j]
	w.rest, w.mixed = w.rest[j:], w.mixed-j
	switch {
	case !digit && !hex && len(head) >= 4:
		w.after = false
		w.n++
		return head, false
	case w.after || head == "":
		return "", false
	}
	w.after = true
	w.n++
	return "", true
}

// pairKey tells whether what stands before a "=" is a name.
func pairKey(s string) bool {
	return letter(s[len(s)-1]) || s[len(s)-1] == ')' || letter(s[0]) && !strings.ContainsAny(s, "<>!")
}

// afterValue returns what follows the value that s begins with: in quotes it can hold spaces.
func afterValue(s string) string {
	if s != "" && s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return s[end+2:]
		}
	}
	for i := 0; i < len(s); i++ {
		if breaks[s[i]] == ends {
			return s[i:]
		}
	}
	return ""
}

// wording is what a log says, with a slot for what differs: the module and the name the device gives the log, then its text.
func wording(m *syslog.Message) string {
	out := append(wordsOf(module(m)), wordsOf(m.Mnemonic)...)
	w := readWords(m.Message)
	for {
		head, value, ok := w.next()
		if !ok {
			return strings.ToValidUTF8(strings.Join(out, " "), "\ufffd")
		}
		if value {
			head += slot
		}
		out = append(out, head)
	}
}

// module returns the module of a log. That of a program can hold the number of a container or a job.
func module(m *syslog.Message) string {
	digits := 0
	for i := 0; i < len(m.Module); i++ {
		if '0' <= m.Module[i] && m.Module[i] <= '9' {
			digits++
		}
	}
	if digits > 2 {
		return slot
	}
	return m.Module
}

// wordsOf splits a wording where it has its spaces. Other white space, such as a no-break space, is text.
func wordsOf(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r <= ' ' && breaks[r] == ends || r == ',' || r == ';' || r == '"' })
}

// FNV-1a, 64 bits. The number is stored and has to stay the same from one version to the next.
const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func hash(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * fnvPrime
	}
	return h
}

// word ends a word: no text holds this byte, so that "ab c" and "a bc" differ.
func word(h uint64) uint64 { return (h ^ 0xff) * fnvPrime }

// kindOf is the number of the kind a log belongs to.
func kindOf(m *syslog.Message) uint64 {
	h := uint64(fnvOffset)
	for _, name := range [...]string{module(m), m.Mnemonic} {
		for name != "" {
			i := 0
			for i < len(name) && breaks[name[i]] != ends {
				i++
			}
			if i > 0 {
				h = word(hash(h, name[:i]))
			}
			name = name[min(i+1, len(name)):]
		}
	}
	w := readWords(m.Message)
	for {
		head, value, ok := w.next()
		if !ok {
			return h
		}
		h = hash(h, head)
		if value {
			h = hash(h, slot)
		}
		h = word(h)
	}
}

// kindOfWording is the number of the logs that have a wording.
func kindOfWording(text string) uint64 {
	h := uint64(fnvOffset)
	for _, x := range wordsOf(text) {
		h = word(hash(h, x))
	}
	return h
}
