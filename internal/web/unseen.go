package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/route66traffic66-star/logbell/internal/unseen"
)

// learnedFile holds the wordings learned as normal, for another Logbell.
type learnedFile struct {
	Kind    string    `json:"kind"`
	Format  int       `json:"format"`
	Created time.Time `json:"created"`
	Logs    []string  `json:"logs"`
}

const (
	learnedKind = "Logbell learned logs"
	maxLearned  = 8 << 20 // bytes of such a file
)

// unseenReady answers the request itself when this server has no watcher.
func (s *Server) unseenReady(w http.ResponseWriter) bool {
	if s.Unseen == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "never-seen logs are not available")
	}
	return s.Unseen != nil
}

func (s *Server) getUnseen(w http.ResponseWriter, r *http.Request) {
	if !s.unseenReady(w) {
		return
	}
	learning, watched := s.Unseen.Status()
	writeJSON(w, map[string]any{"enabled": s.Unseen.On(), "learning": learning, "watched": watched})
}

func (s *Server) putUnseen(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !s.unseenReady(w) || !decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		httpErr(w, "enabled must be true or false")
		return
	}
	if err := s.switchUnseen(*req.Enabled); err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrSaveFailed, err.Error())
		return
	}
	s.getUnseen(w, r)
}

// switchUnseen switches the watch and saves it, so that the setting always says what is the case.
func (s *Server) switchUnseen(on bool) error {
	s.editMu.Lock()
	defer s.editMu.Unlock()
	was := s.Unseen.On()
	if on && !was {
		if err := s.Unseen.Start(); err != nil {
			return errors.Join(err, s.Settings.SetUnseen(false)) // a restored backup may have set it
		}
	}
	if err := s.Settings.SetUnseen(on); err != nil {
		if on && !was {
			s.Unseen.Stop()
		}
		return fmt.Errorf("cannot save: %w", err)
	}
	if was && !on {
		s.Unseen.Stop()
	}
	return nil
}

func (s *Server) exportUnseen(w http.ResponseWriter, r *http.Request) {
	if !s.unseenReady(w) {
		return
	}
	logs, err := s.Unseen.Known()
	if err != nil {
		s.unseenErr(w, err)
		return
	}
	s.Audit.Add(sessionOf(r).User, clientIP(r), "export learned logs", fmt.Sprintf("%d kinds", len(logs)), "ok", "")
	asFile(w, "learned-logs")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	e := json.NewEncoder(w)
	e.SetIndent("", " ") // it is meant to be looked through
	e.SetEscapeHTML(false)
	_ = e.Encode(learnedFile{learnedKind, 1, time.Now().UTC(), logs}) // only fails when the client has gone away
}

func (s *Server) unseenErr(w http.ResponseWriter, err error) {
	if errors.Is(err, unseen.ErrOff) || errors.Is(err, unseen.ErrFile) {
		httpErr(w, err.Error())
		return
	}
	jsonErr(w, http.StatusInternalServerError, ErrInternal, err.Error())
}

func (s *Server) importUnseen(w http.ResponseWriter, r *http.Request) {
	var f learnedFile
	if !s.unseenReady(w) || !decodedMode(w, json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLearned)), &f, false) {
		return
	}
	if f.Kind != learnedKind || f.Format != 1 {
		httpErr(w, "this is no file of learned logs")
		return
	}
	if err := s.Unseen.Import(f.Logs); err != nil {
		s.unseenErr(w, err)
		return
	}
	writeJSON(w, map[string]int{"imported": len(f.Logs)})
}
