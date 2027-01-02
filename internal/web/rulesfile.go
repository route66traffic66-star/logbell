package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/route66traffic66-star/logbell/internal/rules"
)

// A file of rules: what "export" on the page of rules writes.
const (
	product     = "Logbell"
	rulesKind   = "rules"
	rulesFormat = 1
)

// checkedRule is one rule of a file as the import shows it before anything is saved.
type checkedRule struct {
	Name  string      `json:"name"`
	Rule  *rules.Rule `json:"rule,omitempty"`  // with defaults filled in; nothing when it cannot be used
	Error string      `json:"error,omitempty"` // why not
	Here  string      `json:"here,omitempty"`  // a rule of this name exists: same, level (only the level differs) or other
}

// checkRules reads a file of rules, or the plain list GET /api/v1/rules gives, and says of each rule whether it can be used
// and whether there is one of that name. It saves nothing.
func (s *Server) checkRules(w http.ResponseWriter, r *http.Request) {
	var raw json.RawMessage
	if !decode(w, r, &raw) {
		return
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		var f struct {
			Product string            `json:"product"`
			Kind    string            `json:"kind"`
			Format  int               `json:"format"`
			Rules   []json.RawMessage `json:"rules"`
		}
		if err := json.Unmarshal(raw, &f); err != nil || f.Product != product || f.Kind != rulesKind {
			httpErr(w, "this is no file of rules")
			return
		}
		if f.Format != rulesFormat {
			httpErr(w, fmt.Sprintf("the file has format %d, this version reads format %d", f.Format, rulesFormat))
			return
		}
		list = f.Rules
	}
	if len(list) > rules.MaxRules {
		httpErr(w, fmt.Sprintf("the file has %d rules; at most %d are possible", len(list), rules.MaxRules))
		return
	}
	have, names := s.Settings.Get().Rules, map[string]bool{}
	out := make([]checkedRule, 0, len(list))
	for _, x := range list {
		c := checkRule(x, have)
		if c.Error == "" && names[c.Name] {
			c.Rule, c.Error = nil, "the file has another rule of this name"
		}
		names[c.Name] = true
		out = append(out, c)
	}
	writeJSON(w, map[string]any{"rules": out})
}

func checkRule(raw json.RawMessage, have []rules.Rule) checkedRule {
	var x rules.Rule
	var name struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &name) // what is wrong is found below; the name only says where
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	err := d.Decode(&x)
	list := []rules.Rule{x}
	if err == nil {
		err = rules.Validate(list)
	}
	if err == nil {
		err = rules.CheckInput(list)
	}
	if err != nil && err != io.EOF {
		return checkedRule{Name: name.Name, Error: err.Error()}
	}
	x = list[0]
	c := checkedRule{Name: x.Name, Rule: &x}
	if i := slices.IndexFunc(have, func(y rules.Rule) bool { return y.Name == x.Name }); i >= 0 {
		c.Here = compareRules(x, have[i])
	}
	return c
}

// compareRules tells in what two rules of the same name differ. Whether they are switched on
// does not count.
func compareRules(a, b rules.Rule) string {
	a.Enabled, b.Enabled = false, false
	text := func(r rules.Rule) string {
		v, _ := json.Marshal(r) // a rule is plain data that always marshals
		return string(v)
	}
	if text(a) == text(b) {
		return "same"
	}
	a.Severity = b.Severity
	if text(a) == text(b) {
		return "level"
	}
	return "other"
}
