// Package duty knows who is on duty. A channel that belongs to a person rings while that person is on duty; one that
// belongs to nobody (the team's room, an on-call service) always does. Nothing is dropped for want of someone to hear it.
package duty

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Person is somebody who can be on duty.
type Person struct {
	ID       int64   `json:"id"`
	Name     string  `json:"name"`
	Channels []int64 `json:"channels"` // the notification channels that are theirs
	Admin    bool    `json:"admin"`    // hears what nobody on duty can
}

// Turn is one person on one day.
type Turn struct {
	Person int64   `json:"person"`
	Shifts []int   `json:"shifts"`
	Quiet  []int64 `json:"quiet"` // those of their channels that stay silent that day
}

// Roster is the plan for the week.
type Roster struct {
	On bool `json:"on"`
	// Starts are when the morning, the middle and the evening shift begin, in minutes after midnight. Each lasts until the next.
	Starts [3]int    `json:"starts"`
	People []Person  `json:"people"`
	Days   [7][]Turn `json:"days"` // Monday first
}

// New returns the roster of an installation where nobody has set one: off, with the usual hours.
func New() Roster {
	return Roster{Starts: [3]int{8 * 60, 16 * 60, 0}}
}

const (
	minutesPerDay = 24 * 60
	maxName       = 60
	maxPeople     = 500
)

// Settle makes what was sent fit to be kept: no shift twice, no name twice, nobody and nothing that is not there.
func (r *Roster) Settle(channels []int64) error {
	for i, s := range r.Starts {
		if s < 0 || s >= minutesPerDay || slices.Contains(r.Starts[:i], s) {
			return errors.New("three shifts need three different times")
		}
	}
	if len(r.People) > maxPeople {
		return fmt.Errorf("the roster has %d people, at most %d are allowed", len(r.People), maxPeople)
	}
	names, people := map[string]bool{}, make([]Person, 0, len(r.People))
	byID := map[int64]Person{}
	for _, p := range r.People {
		p.Name = strings.TrimSpace(p.Name)
		if n := []rune(p.Name); len(n) > maxName {
			p.Name = strings.TrimSpace(string(n[:maxName]))
		}
		if _, taken := byID[p.ID]; p.ID <= 0 || p.Name == "" || taken {
			continue
		}
		for plain, n := p.Name, 2; names[p.Name]; n++ {
			p.Name = fmt.Sprintf("%s %d", plain, n)
		}
		names[p.Name] = true
		p.Channels = tidy(p.Channels, func(c int64) bool { return slices.Contains(channels, c) })
		byID[p.ID] = p
		people = append(people, p)
	}
	r.People = people
	for d, day := range r.Days {
		kept, seen := make([]Turn, 0, len(day)), map[int64]bool{}
		for _, t := range day {
			p, known := byID[t.Person]
			t.Shifts = tidy(t.Shifts, func(s int) bool { return s >= 0 && s < len(r.Starts) })
			t.Quiet = tidy(t.Quiet, func(c int64) bool { return slices.Contains(p.Channels, c) })
			if !known || seen[t.Person] || len(t.Shifts) == 0 {
				continue
			}
			seen[t.Person] = true
			kept = append(kept, t)
		}
		r.Days[d] = kept
	}
	return nil
}

// tidy returns what is to be kept of a list, in order and once each. It is never nil: the page gets [] and not null.
func tidy[T cmp.Ordered](list []T, keep func(T) bool) []T {
	out := make([]T, 0, len(list))
	for _, x := range list {
		if keep(x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Clone returns a copy that shares nothing with the roster.
func (r Roster) Clone() Roster {
	r.People = slices.Clone(r.People)
	for i := range r.People {
		r.People[i].Channels = slices.Clone(r.People[i].Channels)
	}
	for d := range r.Days {
		r.Days[d] = slices.Clone(r.Days[d])
		for i := range r.Days[d] {
			r.Days[d][i].Shifts = slices.Clone(r.Days[d][i].Shifts)
			r.Days[d][i].Quiet = slices.Clone(r.Days[d][i].Quiet)
		}
	}
	return r
}

// At returns the day (Monday is 0) and the shift. A shift that runs past midnight belongs to the day it began.
func (r Roster) At(at time.Time) (day, shift int) {
	at = at.In(time.Local)
	day, minute := (int(at.Weekday())+6)%7, at.Hour()*60+at.Minute()
	begun, latest := -1, 0
	for i, s := range r.Starts {
		if s <= minute && (begun < 0 || s > r.Starts[begun]) {
			begun = i
		}
		if s > r.Starts[latest] {
			latest = i
		}
	}
	if begun < 0 {
		return (day + 6) % 7, latest
	}
	return day, begun
}

// onDuty calls f for everybody on duty at that time.
func (r Roster) onDuty(at time.Time, f func(Person, Turn)) {
	day, shift := r.At(at)
	for _, t := range r.Days[day] {
		if !slices.Contains(t.Shifts, shift) {
			continue
		}
		if i := slices.IndexFunc(r.People, func(p Person) bool { return p.ID == t.Person }); i >= 0 {
			f(r.People[i], t)
		}
	}
}

// OnDuty returns the names of everybody on duty at that time.
func (r Roster) OnDuty(at time.Time) []string {
	names := []string{}
	r.onDuty(at, func(p Person, _ Turn) { names = append(names, p.Name) })
	return names
}

// Admins returns the names of the people who hear what nobody on duty can.
func (r Roster) Admins() []string {
	names := []string{}
	for _, p := range r.People {
		if p.Admin && len(p.Channels) > 0 {
			names = append(names, p.Name)
		}
	}
	return names
}

// Choose returns which of the channels that would take something get it at that time.
func (r Roster) Choose(takers []int64, at time.Time) []int64 {
	if !r.On {
		return takers
	}
	owned, admins, hearing := map[int64]bool{}, map[int64]bool{}, map[int64]bool{}
	for _, p := range r.People {
		for _, c := range p.Channels {
			owned[c] = true
			if p.Admin {
				admins[c] = true
			}
		}
	}
	r.onDuty(at, func(p Person, t Turn) {
		for _, c := range p.Channels {
			if !slices.Contains(t.Quiet, c) {
				hearing[c] = true
			}
		}
	})
	// Whoever is on duty, else the admins, else everybody: better heard by someone off duty than by nobody.
	for _, hears := range []map[int64]bool{hearing, admins, owned} {
		var chosen []int64
		someone := false
		for _, c := range takers {
			if !owned[c] {
				chosen = append(chosen, c)
			} else if hears[c] {
				chosen, someone = append(chosen, c), true
			}
		}
		if someone {
			return chosen
		}
	}
	return takers // no channel belongs to anybody
}

// Owner returns whose channel this is, and "" when it is nobody's or the roster is off. Of several people the one on duty counts.
func (r Roster) Owner(channel int64, at time.Time) string {
	if !r.On {
		return ""
	}
	name := ""
	r.onDuty(at, func(p Person, _ Turn) {
		if name == "" && slices.Contains(p.Channels, channel) {
			name = p.Name
		}
	})
	if name != "" {
		return name
	}
	for _, p := range r.People {
		if slices.Contains(p.Channels, channel) {
			return p.Name
		}
	}
	return ""
}
