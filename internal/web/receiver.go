package web

import "github.com/route66traffic66-star/logbell/internal/settings"

// Receiver opens the ports Syslog arrives on. A change takes effect before the method returns; one that is not possible
// is refused, and what was in use stays in use.
type Receiver interface {
	SetAddr(addr string) error
	SetTLS(settings.SyslogTLS) error
	// Apply uses the settings a backup brought and says what of them cannot be used on this machine.
	Apply() []string
	// Locked tells whether the startup flag gives the address, so that a saved one waits until the flag is gone.
	Locked() bool
}

type syslogAddr struct {
	Saved  string `json:"saved"`
	Locked bool   `json:"locked,omitempty"` // the startup flag decides, not the saved address
}

func (s *Server) syslogAddr() syslogAddr {
	return syslogAddr{Saved: s.Settings.Get().SyslogAddr, Locked: s.Receiver != nil && s.Receiver.Locked()}
}
