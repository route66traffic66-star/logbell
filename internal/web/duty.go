package web

import (
	"net/http"
	"time"

	"github.com/route66traffic66-star/logbell/internal/duty"
)

// dutyNow says who is on duty at this moment.
type dutyNow struct {
	Day    int      `json:"day"`   // Monday is 0
	Shift  int      `json:"shift"` // 0, 1 or 2, as in starts
	Who    []string `json:"who"`
	Admins []string `json:"admins"` // hear what nobody on duty can
}

// dutyChannel is as much of a notification channel as somebody who may not see its settings needs to read the roster.
type dutyChannel struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Enabled bool   `json:"enabled"`
}

// dutyView is the roster as the page sees it. What it adds is ignored when it comes back.
type dutyView struct {
	duty.Roster
	Now      *dutyNow      `json:"now"`
	Channels []dutyChannel `json:"channels"`
}

func (s *Server) dutyView() dutyView {
	cfg, now := s.Settings.Get(), time.Now()
	v := dutyView{Roster: cfg.Roster(), Channels: []dutyChannel{}}
	v.Now = &dutyNow{Who: v.OnDuty(now), Admins: v.Admins()}
	v.Now.Day, v.Now.Shift = v.At(now)
	for _, t := range cfg.Notify {
		v.Channels = append(v.Channels, dutyChannel{ID: t.ID, Name: t.Name, Type: t.Type, Enabled: t.Enabled})
	}
	return v
}

func (s *Server) getDuty(w http.ResponseWriter, r *http.Request) {
	v := s.dutyView()
	w.Header().Set("ETag", s.revisions.tag(v.Roster))
	writeJSON(w, v)
}

func (s *Server) putDuty(w http.ResponseWriter, r *http.Request) {
	req := dutyView{Roster: duty.New()} // what is left out is as it was shipped
	if !decode(w, r, &req) {
		return
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	if !s.revisions.current(w, r, s.Settings.Get().Roster()) {
		return
	}
	ids := []int64{}
	for _, t := range s.Settings.Get().Notify {
		ids = append(ids, t.ID)
	}
	if err := req.Settle(ids); err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := s.Settings.SetDuty(req.Roster); err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrSaveFailed, "cannot save: "+err.Error())
		return
	}
	s.getDuty(w, r)
}
