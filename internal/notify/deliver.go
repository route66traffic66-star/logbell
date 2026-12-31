package notify

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/route66traffic66-star/logbell/internal/rules"
)

// Retry holds the intervals between retries after a failure (1 + len(Retry) attempts in all). Bots such as DingTalk occasionally rate-limit or time out, and a short-interval retry usually succeeds.
var Retry = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

// maxRetryWait caps a service-requested wait; anything longer waits this long instead, so one alert does not hold a goroutine too long.
const maxRetryWait = 2 * time.Minute

// scrubbed strips addresses and secrets from an error while keeping the permanent-failure / rate-limit judgement.
func scrubbed(err error, t Target) error {
	if err == nil {
		return nil
	}
	secrets := []string{t.Secret, t.URL}
	for k, v := range t.Params {
		if IsSecretParam(t.Type, k) {
			secrets = append(secrets, v)
		}
	}
	msg := scrub(err.Error(), secrets...)
	var f *failure
	if errors.As(err, &f) {
		return &failure{msg: msg, permanent: f.permanent, retryAfter: f.retryAfter, refused: f.refused}
	}
	return errors.New(msg)
}

// Status is one notification channel's delivery state, shown on the page.
type Status struct {
	Key        string    `json:"key"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Sent       int64     `json:"sent"`   // messages delivered successfully
	Failed     int64     `json:"failed"` // messages still failing after all retries
	LastOK     time.Time `json:"last_ok,omitempty"`
	LastFail   time.Time `json:"last_fail,omitempty"`
	LastError  string    `json:"last_error,omitempty"`
	Down       bool      `json:"down"`                  // the latest message still failed after all retries and has not recovered yet
	Retrying   bool      `json:"retrying,omitempty"`    // an attempt has failed and the next one is waited for
	RetryError string    `json:"retry_error,omitempty"` // of that attempt
}

// Notifier handles reliable delivery: retrying failures and recording each channel's state; when a channel fails or recovers it alerts through the other channels.
type Notifier struct {
	mu     sync.Mutex
	status map[string]*Status
	sleep  func(time.Duration)
	send   func(Target, string, rules.Alert) error
	stop   chan struct{} // closed by Drain: nothing waits for a next attempt any more
	// inflight counts running deliveries; idle (on mu) is broadcast when it
	// drops to zero. A WaitGroup would not do: alerts keep arriving while
	// Wait runs (shutdown, tests), and WaitGroup forbids Add concurrent
	// with Wait once the count can reach zero.
	inflight int
	idle     *sync.Cond
	// turns holds, by channel and by what a message is about, the last delivery that was started. The next one about
	// the same thing waits for it, so that a retry cannot make "down" arrive after "recovered".
	turns map[string]*turn
	// Record stores system-generated alerts (channel failure / recovery) so they also appear in the console alert list,
	// and returns the number each got there.
	Record func(rules.Alert) int64
	// Journal keeps what is sent and how every channel took it; nil keeps nothing.
	Journal Journal
	// Roster picks those of the channels that hear something now; nil picks them all.
	Roster func(ts []Target) []Target
}

// turn is a delivery that others may wait for.
type turn struct {
	done  chan struct{}
	about []string // see subjects
	since time.Time
	late  bool // the one before it was given up, so more of them may have gathered meanwhile
	cut   bool // it ended because the program stops, and is still to be made
	lost  bool // it was given up
}

// subjects lists what a notification is about: a rule on a device, or an incident on it.
func subjects(t Target, parts []rules.Alert) []string {
	var out []string
	add := func(a rules.Alert, what string) {
		dev := cmp.Or(a.Host, a.Addr, a.Key)
		if a.AllDevices {
			dev = "*"
		}
		if s := key(t) + "\x00" + strings.ToLower(dev+"\x00"+what); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, a := range parts {
		add(a, "rule:"+a.Rule)
		if a.Merged != "" {
			add(a, "merged:"+a.Merged)
		}
	}
	return out
}

// The states of one channel's delivery of one notification.
const (
	Sending   = "sending"
	Retrying  = "retrying" // an attempt failed, the next one follows
	Delivered = "ok"
	Failed    = "failed" // given up after all attempts
)

// Outcome is how far one channel got with one notification.
type Outcome struct {
	State string
	Parts int    // messages delivered so far
	Tries int    // attempts made, for all messages together
	Error string // of the latest failed attempt, without secrets; once everything is delivered, who did not get it
}

// Journal records notifications. Open is told what goes to which channels and returns where to report how each of them,
// by its place in ts, gets on. Reports for different channels arrive at the same time.
type Journal interface {
	Open(d rules.Digest, ts []Target) (report func(i int, o Outcome))
}

// Default is the process-wide deliverer.
var Default = New()

// New returns a deliverer that knows no channel yet.
func New() *Notifier { return &Notifier{status: map[string]*Status{}, sleep: time.Sleep, send: send} }

// key identifies a channel; it digests the address so the status API does not expose tokens.
func key(t Target) string {
	var ps []string
	for k, v := range t.Params {
		ps = append(ps, k+"="+v)
	}
	sort.Strings(ps)
	h := sha256.Sum256([]byte(t.Type + "\x00" + t.URL + "\x00" + t.Server + "\x00" + t.From + "\x00" + strings.Join(ps, "\x00")))
	return hex.EncodeToString(h[:8])
}

// Send delivers one alert asynchronously to all enabled channels.
func Send(targets []Target, a rules.Alert) { Default.Send(targets, a) }

// Send delivers one alert asynchronously to all enabled channels, each retrying independently.
func (n *Notifier) Send(targets []Target, a rules.Alert) { n.Deliver(targets, rules.Single(a)) }

// Deliver sends a notification asynchronously to the enabled channels the roster picks, each retrying independently.
// The end of an alert goes to every on-call service, whoever is on duty: it has to close what it opened.
func (n *Notifier) Deliver(targets []Target, d rules.Digest) {
	var on []Target
	for _, t := range targets {
		if t.Enabled {
			on = append(on, t)
		}
	}
	if n.Roster == nil {
		n.deliverTo(on, d, targets)
		return
	}
	hear := n.Roster(on)
	n.deliverTo(hear, d, targets)
	var pagers []Target
	for _, t := range on {
		if onCall(t.Type) && !slices.ContainsFunc(hear, func(h Target) bool { return h.ID == t.ID }) {
			pagers = append(pagers, t)
		}
	}
	if over := d.Recoveries(); len(pagers) > 0 && len(over.Parts) > 0 {
		n.deliverTo(pagers, over, targets)
	}
}

// onCall reports whether a channel is a service that keeps an alert open until it is told that it is over.
func onCall(typ string) bool {
	ct := channelTypes[typ]
	return ct != nil && ct.Group == "incident"
}

// deliverTo sends a notification to these channels; targets are all channels there are.
func (n *Notifier) deliverTo(on []Target, d rules.Digest, targets []Target) {
	if len(d.Parts) == 0 {
		return
	}
	report := func(int, Outcome) {}
	if n.Journal != nil {
		report = n.Journal.Open(d, on)
	}
	for i, t := range on {
		n.Start(t, d.Parts, 0, targets, func(o Outcome) { report(i, o) })
	}
}

// Start sends the messages from number from on to one channel, in the background; all are the channels that
// hear about it when this one fails or works again. They wait for an earlier delivery to the channel about the same thing.
func (n *Notifier) Start(t Target, parts []rules.Alert, from int, all []Target, report func(Outcome)) {
	mine := &turn{done: make(chan struct{}), about: subjects(t, parts), since: time.Now()}
	var before []*turn
	n.mu.Lock()
	n.inflight++
	if n.turns == nil {
		n.turns = map[string]*turn{}
	}
	for _, s := range mine.about {
		if b := n.turns[s]; b != nil {
			before = append(before, b)
		}
		n.turns[s] = mine
	}
	n.mu.Unlock()
	go func() {
		defer n.finished()
		defer func() {
			n.mu.Lock()
			for _, s := range mine.about {
				if n.turns[s] == mine {
					delete(n.turns, s)
				}
			}
			n.mu.Unlock()
			close(mine.done)
		}()
		for _, b := range before {
			<-b.done
			mine.cut, mine.late = mine.cut || b.cut, mine.late || b.lost
		}
		if !mine.cut { // what comes after an unfinished message is left to the next run as well, which goes on in order
			n.deliver(t, parts, from, all, report, mine)
		}
	}()
}

// overdue tells whether a delivery has had its time while newer ones wait for it. During an outage they would else
// queue up behind each other and all arrive hours later.
func (n *Notifier) overdue(mine *turn) bool {
	var all time.Duration
	for _, d := range Retry {
		all += d
	}
	if !mine.late || time.Since(mine.since) < all {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.ContainsFunc(mine.about, func(s string) bool { return n.turns[s] != mine })
}

func (n *Notifier) finished() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.inflight--; n.inflight == 0 && n.idle != nil {
		n.idle.Broadcast()
	}
}

// Wait waits until no delivery is running (used before exit and in tests).
// Sends may continue meanwhile; Wait returns at the first moment none is in
// flight, including retries and channel-state alerts they trigger.
func (n *Notifier) Wait() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.idle == nil {
		n.idle = sync.NewCond(&n.mu)
	}
	for n.inflight > 0 {
		n.idle.Wait()
	}
}

// errStopped ends a delivery that was waiting for its next attempt when the program stopped.
var errStopped = errors.New("stopped before the next attempt")

func (n *Notifier) stopping() chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stop == nil {
		n.stop = make(chan struct{})
	}
	return n.stop
}

// pause waits before the next attempt and reports false when Drain cut the wait short.
func (n *Notifier) pause(d time.Duration) bool {
	stop := n.stopping()
	select {
	case <-stop:
		return false
	default:
	}
	slept := make(chan struct{})
	go func() {
		n.sleep(d)
		close(slept)
	}()
	select {
	case <-slept:
		return true
	case <-stop:
		return false
	}
}

// Drain is Wait for a program that is stopping. Messages still get their first attempt, but no delivery waits for a
// retry, and after limit the rest is left alone. What is cut off stays unfinished in the journal, so the next run
// takes it up again.
func (n *Notifier) Drain(limit time.Duration) {
	stop := n.stopping()
	select {
	case <-stop:
	default:
		close(stop)
	}
	done := make(chan struct{})
	go func() {
		n.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		log.Printf("Notifications are still being sent after %s; the next start takes them up again", limit)
	}
}

// deliver sends the messages in order and stops at the first one that cannot be delivered: the rest of a list
// is of no use without its beginning, and Start can take it up again from there.
func (n *Notifier) deliver(t Target, parts []rules.Alert, from int, all []Target, report func(Outcome), mine *turn) {
	o := Outcome{State: Sending, Parts: from}
	var err error
	var without string // who did not get it, when others did
	for o.Parts < len(parts) {
		for _, text := range messages(t.Type, parts[o.Parts]) {
			var missed string
			if missed, err = n.attempts(t, text, parts[o.Parts], &o, report, mine); err != nil {
				break
			}
			without = cmp.Or(without, missed)
		}
		if err != nil {
			break
		}
		if o.Parts++; o.Parts < len(parts) {
			o.State, o.Error = Sending, ""
			report(o)
		}
	}
	if errors.Is(err, errStopped) {
		mine.cut = true
		return // the journal keeps it as unfinished
	}
	mine.lost = err != nil
	if o.State, o.Error = Delivered, without; err != nil {
		o.State, o.Error = Failed, err.Error()
	}
	report(o)
	n.settle(t, parts[min(o.Parts, len(parts)-1)].Rule, o.Parts-from, err, all)
}

// attempts tries to deliver one message until it works or trying again is pointless. A message that part of the
// recipients got is delivered: only those who may take it another time are tried again, and missed says who is left
// without it.
func (n *Notifier) attempts(t Target, text string, a rules.Alert, o *Outcome, report func(Outcome), mine *turn) (missed string, err error) {
	to, arrived := t, false
	var gone []string // why the recipients who will never get it did not
	for i := 0; ; i++ {
		o.Tries++
		err = scrubbed(n.send(to, text, a), t)
		var f *failure
		if errors.As(err, &f) && len(f.refused) > 0 {
			arrived, err = true, nil
			var again []string
			for _, r := range f.refused {
				if r.later && i < len(Retry) {
					again, err = append(again, r.to), f
				} else {
					gone = append(gone, r.why)
				}
			}
			to.URL = strings.Join(again, ", ")
		}
		if err != nil && arrived && (isPermanent(err) || i >= len(Retry)) {
			gone, err = append(gone, err.Error()), nil
		}
		if err == nil {
			if missed = strings.Join(gone, "; "); missed != "" {
				log.Printf("Notification %s (%s) was sent, but not to everybody: %s", t.Name, t.Type, missed)
			}
			return missed, nil
		}
		if isPermanent(err) {
			log.Printf("Notification %s (%s) failed and retrying cannot succeed; giving up: %v", t.Name, t.Type, err)
			return "", err
		}
		if i >= len(Retry) || n.overdue(mine) {
			return "", err
		}
		wait := Retry[i]
		if w := min(retryWait(err), maxRetryWait); w > wait {
			wait = w // the service asked for a longer wait (rate limit); wait as it says
		}
		log.Printf("Notification %s (%s) attempt %d failed; retrying in %s: %v", t.Name, t.Type, i+1, wait, err)
		o.State, o.Error = Retrying, err.Error()
		report(*o)
		n.noteRetrying(t, err)
		if !n.pause(wait) {
			return "", errStopped
		}
	}
}

// noteRetrying shows a channel as in trouble while its attempts are still going on.
func (n *Notifier) noteRetrying(t Target, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := n.status[key(t)]
	if st == nil {
		st = &Status{Key: key(t)}
		n.status[key(t)] = st
	}
	st.Name, st.Type, st.Retrying, st.RetryError = t.Name, t.Type, true, err.Error()
}

// settle updates the channel's state after a notification about rule, and tells the other channels when the state changed.
func (n *Notifier) settle(t Target, rule string, sent int, err error, all []Target) {
	now := time.Now()
	n.mu.Lock()
	st := n.status[key(t)]
	if st == nil {
		st = &Status{Key: key(t)}
		n.status[key(t)] = st
	}
	st.Name, st.Type = t.Name, t.Type
	wasDown := st.Down
	st.Retrying, st.RetryError = false, ""
	st.Sent += int64(sent)
	if err == nil {
		st.LastOK, st.Down = now, false
	} else {
		st.Failed++
		st.LastFail, st.LastError, st.Down = now, err.Error(), true
	}
	n.mu.Unlock()

	if rule == ruleChannel { // a channel-state alert must not itself trigger channel-state alerts, avoiding a loop
		if err != nil {
			log.Printf("Notification %s: cannot send the channel status alert: %v", t.Name, err)
		}
		return
	}
	switch {
	case err != nil && !wasDown:
		log.Printf("Notification channel %s (%s) is failing: %v", t.Name, t.Type, err)
		how := fmt.Sprintf("failed %d times in a row", len(Retry)+1)
		if isPermanent(err) {
			how = "refuses messages"
		}
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "critical", Level: "crit",
			Source: "system", Count: 1, Text: fmt.Sprintf("Notification channel \"%s\" (%s) %s; alerts raised meanwhile may not have been delivered: %v\nUndelivered alert: %s",
				t.Name, TypeName(t.Type), how, err, rule)})
	case err == nil && wasDown:
		n.system(others(all, t), rules.Alert{Time: now, Rule: ruleChannel, Key: t.Name, Severity: "info", Level: "info",
			Source: "system", Count: 1, Recovered: true, Text: fmt.Sprintf("Notification channel \"%s\" (%s) has recovered", t.Name, TypeName(t.Type))})
	}
}

func (n *Notifier) system(targets []Target, a rules.Alert) {
	if n.Record != nil {
		a.StoreID = n.Record(a)
	}
	if len(targets) > 0 {
		n.Send(targets, a)
	}
}

const ruleChannel = "Notification channel failure"

// TypeName returns a channel type's display name; unknown types are returned as-is.
func TypeName(id string) string {
	if n, ok := typeName[id]; ok {
		return n
	}
	if ct := channelTypes[id]; ct != nil {
		return ct.Name
	}
	return id
}

var typeName = map[string]string{"dingtalk": "DingTalk", "feishu": "Feishu", "wecom": "WeCom", "webhook": "Webhook", "mail": "Email (local)", "smtp": "Email (SMTP)"}

func others(all []Target, t Target) []Target {
	var out []Target
	for _, x := range all {
		if x.Enabled && key(x) != key(t) {
			out = append(out, x)
		}
	}
	return out
}

// Statuses returns each channel's state.
func (n *Notifier) Statuses() []Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Status, 0, len(n.status))
	for _, s := range n.status {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Restore takes over what is known about channels from before this start.
func (n *Notifier) Restore(old []Status) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, s := range old {
		if n.status[s.Key] == nil {
			n.status[s.Key] = &s
		}
	}
}

// Down returns how many of these channels are switched on and failing (used by the health check).
func (n *Notifier) Down(targets []Target) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, t := range targets {
		if s := n.status[key(t)]; t.Enabled && s != nil && s.Down {
			c++
		}
	}
	return c
}

// Key returns a channel's state identifier, so the page can match configuration to state.
func Key(t Target) string { return key(t) }
