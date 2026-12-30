package web

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/route66traffic66-star/logbell/internal/archive"
)

// archiveCheck is the check of the archive that is running, or the last one there was. Years of logs take longer to
// read than a request may wait, so it goes on by itself and the page asks how far it is.
type archiveCheck struct {
	mu  sync.Mutex
	cur archiveCheckView
}

type archiveCheckView struct {
	archive.Check
	Running  bool       `json:"running"`
	Started  *time.Time `json:"started"` // null: never since Logbell was started
	Finished *time.Time `json:"finished"`
	Error    string     `json:"error,omitempty"` // why it could not be finished
}

func (c *archiveCheck) get() archiveCheckView {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.cur
	v.Problems = append([]archive.Problem{}, v.Problems...)
	return v
}

// begin starts a check, unless one is running.
func (c *archiveCheck) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur.Running {
		return false
	}
	now := time.Now()
	c.cur = archiveCheckView{Running: true, Started: &now}
	return true
}

func (c *archiveCheck) set(x archive.Check) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur.Check = x
}

func (c *archiveCheck) end(x archive.Check, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.cur.Check, c.cur.Running, c.cur.Finished = x, false, &now
	if err != nil {
		c.cur.Error = err.Error()
	}
}

func (s *Server) hasArchive(w http.ResponseWriter) bool {
	if s.Archive == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "log archiving is not enabled")
	}
	return s.Archive != nil
}

func (s *Server) getArchiveCheck(w http.ResponseWriter, _ *http.Request) {
	if s.hasArchive(w) {
		writeJSON(w, s.archCheck.get())
	}
}

// startArchiveCheck compares the archive with its checksums, in the background.
func (s *Server) startArchiveCheck(w http.ResponseWriter, _ *http.Request) {
	if !s.hasArchive(w) {
		return
	}
	if s.archCheck.begin() {
		go func() {
			c, err := s.Archive.Verify(s.Ctx, s.archCheck.set)
			s.archCheck.end(c, err)
			switch {
			case errors.Is(err, context.Canceled): // Logbell is stopping
			case err != nil:
				log.Printf("The check of the log archive could not be finished: %v", err)
			case c.Wrong > 0:
				log.Printf("The check of the log archive found %d files that are not as Logbell left them, such as %s (%s)", c.Wrong, c.Problems[0].File, c.Problems[0].What)
			}
		}()
	}
	writeJSON(w, s.archCheck.get())
}

// archiveDevice is a device of the archive with the name it has in the logs.
type archiveDevice struct {
	archive.Device
	Name string `json:"name,omitempty"`
}

func (s *Server) archiveDevices(w http.ResponseWriter, _ *http.Request) {
	if !s.hasArchive(w) {
		return
	}
	ds, err := s.Archive.Devices()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrInternal, "cannot read the log archive: "+err.Error())
		return
	}
	names := map[string]string{}
	for _, x := range s.Store.Sources(time.Now()) {
		names[archive.DirName(x.Source)] = x.Host
	}
	out := make([]archiveDevice, 0, len(ds))
	for _, d := range ds {
		out = append(out, archiveDevice{d, names[d.Dir]})
	}
	writeJSON(w, out)
}

// exportArchive sends the original lines of some days as one .log.gz: device (empty is all), from, to.
func (s *Server) exportArchive(w http.ResponseWriter, r *http.Request) {
	if !s.hasArchive(w) {
		return
	}
	q := r.URL.Query()
	device, from, to := q.Get("device"), q.Get("from"), q.Get("to")
	e, err := s.Archive.Export(device, from, to)
	switch {
	case errors.Is(err, archive.ErrNothing):
		jsonErr(w, http.StatusNotFound, ErrNotFound, err.Error())
		return
	case err != nil:
		httpErr(w, err.Error())
		return
	}
	name := device
	if name == "" {
		name = "all"
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="logbell-`+name+`-`+from+`-`+to+`.log.gz"`) // device is the name of a directory here, so it needs no quoting
	if r.Method == http.MethodHead {                                                                        // only whether there is something to send
		return
	}
	sess := sessionOf(r)
	s.Audit.Add(sess.User, clientIP(r), "export log archive", name+" "+from+" "+to, "ok", "")
	if err := e.Send(r.Context(), w); err != nil {
		if r.Context().Err() == nil {
			log.Printf("The export of the log archive broke off: %v", err)
		}
		// The download must fail and not merely be short: with no time left to end the answer, the connection is cut.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Unix(1, 0)) // where that is not possible, the end of the gzip file is missing all the same
	}
}
