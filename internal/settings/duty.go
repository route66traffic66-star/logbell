package settings

import (
	"time"

	"github.com/route66traffic66-star/logbell/internal/duty"
	"github.com/route66traffic66-star/logbell/internal/notify"
)

// numberChannels gives every channel a number of its own. A channel sent without one, as programs written before
// there were numbers do, keeps the one its namesake among the old channels has.
func (s *Settings) numberChannels(old []notify.Target) {
	known, used := map[int64]bool{}, map[int64]bool{}
	for _, t := range old {
		known[t.ID] = true
	}
	for i := range s.Notify {
		id := s.Notify[i].ID
		if id <= 0 || used[id] || (old != nil && !known[id]) {
			s.Notify[i].ID = 0
			continue
		}
		used[id] = true
		s.LastChannel = max(s.LastChannel, id)
	}
	for i := range s.Notify {
		t := &s.Notify[i]
		for _, o := range old {
			if t.ID == 0 && o.Type == t.Type && o.Name == t.Name && !used[o.ID] {
				t.ID = o.ID
			}
		}
		if t.ID == 0 {
			s.LastChannel++
			t.ID = s.LastChannel
		}
		used[t.ID] = true
	}
}

// settleDuty makes the roster fit the channels there are.
func (s *Settings) settleDuty() error {
	if s.Duty == nil {
		return nil
	}
	ids := make([]int64, 0, len(s.Notify))
	for _, t := range s.Notify {
		ids = append(ids, t.ID)
	}
	return s.Duty.Settle(ids)
}

func cloneDuty(r *duty.Roster) *duty.Roster {
	if r == nil {
		return nil
	}
	c := r.Clone()
	return &c
}

// Roster returns the duty roster; one that was never set is off.
func (s Settings) Roster() duty.Roster {
	if s.Duty == nil {
		r := duty.New()
		_ = r.Settle(nil) // as shipped it is in order; this only turns missing lists into empty ones
		return r
	}
	return *s.Duty
}

// SetDuty saves the duty roster.
func (s *Store) SetDuty(r duty.Roster) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Duty
	s.cur.Duty = cloneDuty(&r)
	err := s.cur.settleDuty()
	if err == nil {
		err = s.save()
	}
	if err != nil {
		s.cur.Duty = old
	}
	return err
}

// OnDuty returns which of the channels hear something at that time. One that is switched off is nobody to rely on.
func (s Settings) OnDuty(channels []notify.Target, at time.Time) []notify.Target {
	if s.Duty == nil || !s.Duty.On {
		return channels
	}
	ids := make([]int64, 0, len(channels))
	for _, t := range channels {
		if t.Enabled {
			ids = append(ids, t.ID)
		}
	}
	hears := map[int64]bool{}
	for _, id := range s.Duty.Choose(ids, at) {
		hears[id] = true
	}
	out := make([]notify.Target, 0, len(channels))
	for _, t := range channels {
		if hears[t.ID] {
			out = append(out, t)
		}
	}
	return out
}
