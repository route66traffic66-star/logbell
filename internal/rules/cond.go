package rules

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	"github.com/route66traffic66-star/logbell/internal/rematch"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// Cond is a field condition, e.g. port_desc contains "uplink", state equals down, cpu greater than 80.
type Cond struct {
	Field string `json:"field"`
	Op    string `json:"op"` // eq ne contains ncontains prefix regex nregex in nin gt ge lt le exists nexists
	Value string `json:"value,omitempty"`

	re    *regexp.Regexp
	insts int // program size when Op is regex/nregex, as in syslog.Pattern
	vals  []string
	num   float64
}

// heavy reports whether this condition's regex is too large for the one-pass set.
func (c *Cond) heavy() bool { return c.insts > rematch.MaxInsts }

// Ops lists the supported comparison operators and their Chinese names, for the web UI.
var Ops = map[string]string{"eq": "equals", "ne": "does not equal", "contains": "contains", "ncontains": "does not contain", "prefix": "starts with",
	"regex": "matches regex", "nregex": "does not match regex", "in": "is one of (comma-separated)", "nin": "is not one of", "gt": "greater than", "ge": "greater than or equal to",
	"lt": "less than", "le": "less than or equal to", "exists": "has a value", "nexists": "has no value"}

func (c *Cond) compile() error {
	if c.Field == "" {
		return fmt.Errorf("a field condition lacks the field name")
	}
	if _, ok := Ops[c.Op]; !ok {
		return fmt.Errorf("field %s has an invalid operator: %q", c.Field, c.Op)
	}
	if len(c.Value) > maxPatternLen {
		return fmt.Errorf("field %s: the value is %d characters long; at most %d are allowed", c.Field, len(c.Value), maxPatternLen)
	}
	switch c.Op {
	case "regex", "nregex":
		re, err := regexp.Compile(c.Value)
		if err != nil {
			return fmt.Errorf("field %s has an invalid regex: %v", c.Field, err)
		}
		c.re = re
		if t, err := syntax.Parse(c.Value, syntax.Perl); err == nil {
			if prog, err := syntax.Compile(t.Simplify()); err == nil {
				c.insts = len(prog.Inst)
			}
		}
	case "in", "nin":
		c.vals = nil
		for _, v := range strings.FieldsFunc(c.Value, func(r rune) bool { return r == ',' || r == '\uff0c' }) {
			c.vals = append(c.vals, strings.ToLower(strings.TrimSpace(v)))
		}
	case "gt", "ge", "lt", "le":
		n, err := strconv.ParseFloat(strings.TrimSpace(c.Value), 64)
		if err != nil {
			return fmt.Errorf("the comparison value of field %s must be a number: %q", c.Field, c.Value)
		}
		c.num = n
	}
	return nil
}

// Field returns a log field value: a built-in field or an extracted field.
func Field(m *syslog.Message, name string) (string, bool) {
	switch name {
	case "host":
		return m.Host, m.Host != ""
	case "source":
		return m.Source, true
	case "vendor":
		return m.Vendor, m.Vendor != ""
	case "module":
		return m.Module, m.Module != ""
	case "mnemonic":
		return m.Mnemonic, m.Mnemonic != ""
	case "level":
		return m.Level, true
	case "severity":
		return strconv.Itoa(m.Severity), true
	case "message":
		return m.Message, true
	case "raw": // the whole line, including the program name or the %LINK-3-UPDOWN part that message leaves out
		return m.Raw, true
	case "input":
		return m.Input, m.Input != ""
	case "fault_object": // which one of its kind: the neighbour, tunnel, power supply, address or port the log is about
		v := m.Object()
		return v, v != ""
	}
	v, ok := m.Fields[name]
	return v, ok && v != ""
}

func (c *Cond) match(m *syslog.Message) bool {
	v, ok := Field(m, c.Field)
	lv, lc := strings.ToLower(v), strings.ToLower(c.Value)
	switch c.Op {
	case "exists":
		return ok
	case "nexists":
		return !ok
	case "eq":
		return lv == lc
	case "ne":
		return lv != lc
	case "contains":
		return strings.Contains(lv, lc)
	case "ncontains":
		return !strings.Contains(lv, lc)
	case "prefix":
		return strings.HasPrefix(lv, lc)
	case "regex":
		return c.re.MatchString(v)
	case "nregex":
		return !c.re.MatchString(v)
	case "in", "nin":
		in := false
		for _, x := range c.vals {
			in = in || x == lv
		}
		return in == (c.Op == "in")
	}
	n, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), "%"), 64)
	if err != nil {
		return false
	}
	switch c.Op {
	case "gt":
		return n > c.num
	case "ge":
		return n >= c.num
	case "lt":
		return n < c.num
	case "le":
		return n <= c.num
	}
	return false
}
