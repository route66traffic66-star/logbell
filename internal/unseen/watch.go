// Package unseen reports logs a device has never sent before.
//
// Rules find what somebody has thought of. A fault with a wording of its own passes them by and is only stored. But one
// device sends few kinds of logs, however many logs there are: a switch some hundred, once the numbers, addresses and ports
// are taken out (see wording). So each device is listened to for seven days, without any report, and from then on a kind it
// has not sent in that time raises one warning.
//
// A log a rule matches is that rule's: it is not learned and not reported here, in the seven days or after them. What is
// kept is bounded; a device that fills its bound, or all devices together filling theirs, is forgotten whole and learns
// again for seven days. Those kinds were not reported, so they are taken for normal logs, and the watch never goes quiet
// for good.
//
// It is off until somebody switches it on, and it stands apart from everything else: receiving logs, storing them and the
// rules do not wait for it, and when something goes wrong in here it is switched off and says so.
package unseen

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/route66traffic66-star/logbell/internal/kb"
	"github.com/route66traffic66-star/logbell/internal/rules"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// Rule is the name the alerts carry. It is no rule of the list.
const Rule = "never-seen log"

const learnFor = 7 * 24 * 60 // minutes each device is listened to first

// What is kept in memory needs a bound, because device names and wordings come from the network. Reaching it forgets what
// was learned and starts the seven days again. They are variables for the tests.
var (
	maxPerDevice = 1000
	maxAll       = 50000
	maxHeld      = 2 << 20 // bytes of wordings that wait to be saved. In a flood the others are known without their text
)

type device struct {
	name string // a copy: the one in a log is a piece of its line, and would keep the whole line in memory
	left int    // minutes it still learns
	seen map[uint64]struct{}
}

func (d *device) knows(kind uint64) bool {
	_, ok := d.seen[kind]
	return ok
}

// everyone is the name under which the kinds of an imported file are kept: they are known on every device.
const everyone = ""

// kindLeft stands for no kind of log: its row holds the minutes a device still learns.
const kindLeft = 0

type key struct {
	device string
	kind   uint64
}

type entry struct {
	left int    // in the row of kindLeft
	text string // the wording of a kind that was learned. One that was reported has none: it is no part of a file
	drop bool   // on the row of kindLeft: the kinds of this device in the table are forgotten first
	wipe bool   // the whole table is forgotten first, and this entry itself is no row
}

// Watcher learns and watches. All methods are safe for concurrent use.
type Watcher struct {
	OnError func(error) // what could not be saved, and is tried again
	OnFault func(error) // it had to switch itself off; both are set once before use

	db *sql.DB
	on atomic.Bool

	dbMu sync.Mutex // one at a time: switching, saving, exporting, importing

	mu      sync.Mutex // never held while the database is written: receiving logs waits for it
	devs    map[string]*device
	all     int // devices and their kinds
	unsaved map[key]entry
	held    int // bytes of wordings in unsaved
}

// New returns a watcher that is off. The database is not touched.
func New(db *sql.DB) *Watcher {
	w := &Watcher{db: db, OnError: func(error) {}, OnFault: func(error) {}}
	w.reset()
	return w
}

func (w *Watcher) reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.devs, w.unsaved = map[string]*device{everyone: {seen: map[uint64]struct{}{}}}, map[key]entry{}
	w.all, w.held = 0, 0
}

// On tells whether logs are learned and watched.
func (w *Watcher) On() bool { return w.on.Load() }

// ErrOff is the answer to what needs the watch to be on.
var ErrOff = errors.New("the watch for never-seen logs is off")

// Start switches the watch on. Every device begins to learn.
func (w *Watcher) Start() error {
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	if err := w.create(true); err != nil {
		return err
	}
	w.reset()
	w.on.Store(true)
	return nil
}

// Resume goes on with what was learned before the program stopped.
func (w *Watcher) Resume() error {
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	if err := w.create(false); err != nil {
		return err
	}
	w.reset()
	if err := w.load(); err != nil {
		w.reset()
		return err
	}
	w.on.Store(true)
	return nil
}

// Stop switches the watch off and deletes what was learned. It is off in any case; a table that cannot be deleted is left.
func (w *Watcher) Stop() {
	w.on.Store(false)
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	w.reset()
	if _, err := w.db.Exec(`DROP TABLE IF EXISTS unseen_logs`); err != nil {
		w.OnError(fmt.Errorf("cannot delete what was learned: %w", err))
	}
}

// fault switches the watch off because something went wrong in it. What was learned stays on the disk.
func (w *Watcher) fault(err error) {
	if w.on.Swap(false) {
		w.OnFault(err)
	}
}

// guard keeps a mistake in here from stopping the program. It is to be deferred.
func (w *Watcher) guard() {
	if v := recover(); v != nil {
		w.fault(fmt.Errorf("unexpected: %v", v))
	}
}

// requests are the access logs of web servers: every address somebody asks for would be a wording of its own.
func requests(m *syslog.Message) bool {
	switch m.Vendor {
	case "access", "apache", "nginx", "caddy", "haproxy", "traefik":
		return true
	}
	return m.Fields["method"] != "" && m.Fields["path"] != ""
}

// Observe takes one log and returns the alert it raises, if any. matched tells that a rule matches it, whatever that rule
// does: then it is left to the rule, and it is not learned either. Access logs of web servers and what Logbell logs about
// ports itself are not looked at.
func (w *Watcher) Observe(m *syslog.Message, matched bool) []rules.Alert {
	if !w.on.Load() || m.Input == syslog.InputSNMP || requests(m) {
		return nil
	}
	defer w.guard()
	kind, name := kindOf(m), cmp.Or(m.Device, m.Host, m.Source, "-")
	w.mu.Lock()
	defer w.mu.Unlock()
	d := w.devs[name]
	if d == nil {
		if w.all >= maxAll {
			w.clearAll()
		}
		d = w.addDevice(name)
	}
	name = d.name
	if d.knows(kind) || w.devs[everyone].knows(kind) || matched {
		return nil
	}
	learning := d.left > 0
	if learning && m.Severity <= 2 { // what the device itself calls critical is never learned
		return nil
	}
	switch {
	case w.all >= maxAll:
		w.clearAll()
		d, learning = w.addDevice(name), true
	case len(d.seen) >= maxPerDevice:
		w.clearDevice(d)
		learning = true
	}
	w.all++
	d.seen[kind] = struct{}{}
	text := wording(m)
	if learning {
		if w.held+len(text) > maxHeld {
			text = ""
		}
		w.held += len(text)
		w.unsaved[key{name, kind}] = entry{text: text}
		return nil
	}
	w.unsaved[key{name, kind}] = entry{} // reported once
	a := alert(m, name, text)
	a.Level, a.Severity, a.Message, a.Samples = m.Level, "warning", m.Raw, []string{m.Raw}
	if lib, err := kb.Default(); err == nil {
		if hit, ok := lib.Match(m.Vendor, m.Module, m.Mnemonic, m.Raw); ok {
			a.KB = &hit
		}
	}
	return []rules.Alert{a}
}

// addDevice starts a device learning. The caller holds mu.
func (w *Watcher) addDevice(name string) *device {
	name = strings.Clone(name) // a copy: the one in a log is a piece of its line
	d := &device{name: name, left: learnFor, seen: map[uint64]struct{}{}}
	w.devs[name] = d
	w.all++
	w.unsaved[key{name, kindLeft}] = entry{left: d.left}
	return d
}

// clearDevice forgets what a device sent and lets it learn again. The caller holds mu.
func (w *Watcher) clearDevice(d *device) {
	w.all -= len(d.seen)
	d.seen, d.left = map[uint64]struct{}{}, learnFor
	for k, e := range w.unsaved {
		if k.device == d.name && k.kind != kindLeft {
			w.held -= len(e.text)
			delete(w.unsaved, k)
		}
	}
	w.unsaved[key{d.name, kindLeft}] = entry{left: learnFor, drop: true}
}

// clearAll forgets every device and every imported kind. The caller holds mu.
func (w *Watcher) clearAll() {
	w.devs = map[string]*device{everyone: {seen: map[uint64]struct{}{}}}
	w.all, w.held = 0, 0
	w.unsaved = map[key]entry{{everyone, kindLeft}: {wipe: true}}
}

// alert makes an alert about a log of a device. about is what tells it from the others of that device.
func alert(m *syslog.Message, name, about string) rules.Alert {
	const length = 80
	host := cmp.Or(m.Host, name)
	about = strings.ReplaceAll(strings.ToValidUTF8(about[:min(len(about), length)], ""), "|", " ")
	return rules.Alert{Time: m.Received, Rule: Rule, Key: host + " " + about, Count: 1, Window: "-", Source: "syslog", Host: host, Addr: m.Source, Events: m.Events}
}

// Run counts the time learned and saves, once a minute until ctx ends. It is a goroutine of its own, so that a database that
// is slow or locked holds up nothing else.
func (w *Watcher) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Minute()
		}
	}
}

// Minute is what Run does once a minute.
func (w *Watcher) Minute() {
	if !w.on.Load() {
		return
	}
	defer w.guard()
	w.pass()
	w.Save()
}

// pass counts one minute for every device that learns.
func (w *Watcher) pass() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, d := range w.devs {
		if d.left > 0 {
			d.left--
			e := w.unsaved[key{name, kindLeft}] // a drop waiting to be saved stays
			e.left = d.left
			w.unsaved[key{name, kindLeft}] = e
		}
	}
}

// Save writes what is not saved yet. What cannot be written stays for the next time.
func (w *Watcher) Save() {
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	if !w.on.Load() {
		return
	}
	if err := w.save(); err != nil {
		w.OnError(err)
	}
}

// Status says how many devices still learn and how many are watched.
func (w *Watcher) Status() (learning, watched int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for name, d := range w.devs {
		switch {
		case name == everyone:
		case d.left > 0:
			learning++
		default:
			watched++
		}
	}
	return learning, watched
}

// Known returns the wordings that were learned, for another Logbell. Those that hold the name of a device are
// left out. What else a wording can hold is up to the logs: a user name or a password without a digit looks like any word.
func (w *Watcher) Known() ([]string, error) {
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	if !w.on.Load() {
		return nil, ErrOff
	}
	if err := w.save(); err != nil {
		return nil, err
	}
	names := map[string]bool{}
	w.mu.Lock()
	for name := range w.devs {
		names[strings.ToLower(name)] = true
	}
	w.mu.Unlock()
	out := []string{}
	err := w.rows(`SELECT DISTINCT '', 0, 0, text FROM unseen_logs WHERE text <> '' ORDER BY text`, func(_ key, e entry) {
		if !slices.ContainsFunc(wordsOf(e.text), func(x string) bool { return names[strings.ToLower(strings.Trim(x, ".:'()[]"))] }) {
			out = append(out, e.text)
		}
	})
	return out, err
}

// ErrFile is the answer to a list of wordings that cannot be taken over.
var ErrFile = errors.New("this file cannot be used")

const maxImport = 20000 // wordings

// Import makes wordings known on every device. It takes all of them or none.
func (w *Watcher) Import(texts []string) error {
	w.dbMu.Lock()
	defer w.dbMu.Unlock()
	if !w.on.Load() {
		return ErrOff
	}
	if len(texts) > maxImport {
		return fmt.Errorf("%w: it has %d logs, and at most %d are possible", ErrFile, len(texts), maxImport)
	}
	add := map[key]entry{}
	for i, x := range texts {
		if x = strings.Join(wordsOf(x), " "); x == "" || len(x) > 2*maxText {
			return fmt.Errorf("%w: log %d of it is empty or too long", ErrFile, i+1)
		}
		add[key{everyone, kindOfWording(x)}] = entry{text: x}
	}
	w.mu.Lock()
	room := maxAll - w.all
	w.mu.Unlock()
	if len(add) > room {
		return fmt.Errorf("%w: there is no room for so many kinds of logs", ErrFile)
	}
	if err := w.write(add, len(add)); err != nil { // not perTx at a time: all or nothing, and the largest file takes a fraction of a second
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for k := range add {
		if !w.devs[everyone].knows(k.kind) {
			w.all++
		}
		w.devs[everyone].seen[k.kind] = struct{}{}
	}
	return nil
}
