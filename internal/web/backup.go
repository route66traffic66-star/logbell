package web

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/route66traffic66-star/logbell/internal/auth"
	"github.com/route66traffic66-star/logbell/internal/portmon"
	"github.com/route66traffic66-star/logbell/internal/rules"
	"github.com/route66traffic66-star/logbell/internal/secret"
	"github.com/route66traffic66-star/logbell/internal/settings"
	"github.com/route66traffic66-star/logbell/internal/store"
)

// Input describes the state of one ingestion method, for display on the System page.
type Input struct {
	Name        string `json:"name"`                  // syslog / syslog-tls
	Addr        string `json:"addr"`                  // listen address; empty means not enabled
	Detail      string `json:"detail,omitempty"`      // reason enabling failed, etc.
	Fingerprint string `json:"fingerprint,omitempty"` // TLS certificate SHA-256 fingerprint, for checking on the device
	MTLS        bool   `json:"mtls,omitempty"`        // whether a client certificate is required
	// SendHost is the host address switches should send logs to (derived from the address used to reach the console; see sendHost); filled in only in API responses.
	SendHost string `json:"send_host,omitempty"`

	Cert *x509.Certificate `json:"-"` // the certificate of a TLS input, for the check of its expiry
}

// Inputs holds the state of each ingestion method; listener goroutines may update it concurrently.
type Inputs struct {
	mu   sync.Mutex
	list []Input
}

// Set replaces the ingestion method that has the name of x, or registers it.
func (in *Inputs) Set(x Input) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for i := range in.list {
		if in.list[i].Name == x.Name {
			in.list[i] = x
			return
		}
	}
	in.list = append(in.list, x)
}

// List returns a copy.
func (in *Inputs) List() []Input {
	if in == nil {
		return []Input{}
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	return append([]Input{}, in.list...)
}

// Backup is the backup file format: settings (credentials encrypted; restoring to another instance also requires copying secret.key) accounts (password hashes only) and SNMP devices. Logs and the audit log are backed up separately as files.
type Backup struct {
	Product  string            `json:"product"`
	Format   int               `json:"format"`
	Created  time.Time         `json:"created"`
	Settings settings.Settings `json:"settings"`
	Users    []auth.User       `json:"users,omitempty"` // the tokens field in old backups is ignored: API tokens have been removed
	// Devices polled over SNMP. Backups up to 3.7.2 do not have them: null leaves the current ones alone, an empty list removes them.
	PortMon []portmon.DeviceConfig `json:"portmon"`
	// Maintenance windows and permanent acknowledgements: what holds notifications back. Backups up to 3.9.0 do not
	// have them: null leaves the current ones alone.
	Mutes []store.Mute `json:"mutes"`
	Acks  []store.Ack  `json:"permanent_acks"`
	// After how long without a log each source is reported. Backups up to 3.11.8 do not have it: null leaves the current settings alone.
	Silence []store.SilenceSetting `json:"silence"`
	// The certificate uploaded for the console. Only a backup that is encrypted as a whole has it.
	WebCert string `json:"web_cert,omitempty"`
	WebKey  string `json:"web_key,omitempty"`
}

// The formats of a backup file.
const (
	formatPlain  = 1 // a Backup, its credentials encrypted with secret.key
	formatLocked = 2 // a LockedBackup
)

// LockedBackup is a Backup with all credentials readable, encrypted as a whole with a password. Another machine needs
// the file and the password, and no secret.key.
type LockedBackup struct {
	Product string    `json:"product"`
	Format  int       `json:"format"`
	Created time.Time `json:"created"`
	secret.Locked
}

// maxBackup limits a backup file. It is larger than other requests, because a switch can have hundreds of ports.
const maxBackup = 24 << 20

// collect gathers what both kinds of backup hold in the same way.
func (s *Server) collect() (Backup, error) {
	now := time.Now()
	b := Backup{Product: "Logbell", Format: formatPlain, Created: now.UTC(), Users: s.Auth.Export(), Mutes: s.Store.Mutes(now), Acks: []store.Ack{}}
	for _, a := range s.Store.Acks(now) {
		if a.Permanent {
			b.Acks = append(b.Acks, a)
		}
	}
	var err error
	b.Silence, err = s.Store.SilenceSettings()
	return b, err
}

const noBackup = "cannot write the backup: "

func asFile(w http.ResponseWriter, name string) {
	w.Header().Set("Content-Disposition", `attachment; filename="logbell-`+name+`-`+time.Now().Format("20060102-150405")+`.json"`)
}

func (s *Server) backup(w http.ResponseWriter, r *http.Request) {
	b, err := s.collect()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrInternal, noBackup+err.Error())
		return
	}
	b.Settings = s.Settings.Sealed()
	if s.PortMon != nil {
		devs, err := s.PortMon.Export()
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, ErrInternal, "cannot encrypt the SNMP credentials: "+err.Error())
			return
		}
		b.PortMon = devs
	}
	asFile(w, "backup")
	sess := sessionOf(r)
	s.Audit.Add(sess.User, clientIP(r), "download configuration backup", "", "ok", "")
	writeJSON(w, b)
}

// lockedBackup answers with everything that was set up as one file that only the password opens: {password}.
func (s *Server) lockedBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	b, err := s.collect()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrInternal, noBackup+err.Error())
		return
	}
	b.Settings = s.Settings.Get()
	if s.PortMon != nil {
		b.PortMon = s.PortMon.Plain()
	}
	if s.WebTLS != nil {
		b.WebCert, b.WebKey = s.WebTLS.uploaded()
	}
	plain, err := json.Marshal(b)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, ErrInternal, noBackup+err.Error())
		return
	}
	locked, err := secret.Lock(req.Password, plain)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	asFile(w, "backup-encrypted")
	writeJSON(w, LockedBackup{Product: "Logbell", Format: formatLocked, Created: b.Created, Locked: locked})
}

// restore restores a backup: validate it fully first, then replace the settings in one go and hot-reload, and the SNMP devices; accounts are replaced only if the backup contains a usable admin.
func (s *Server) restore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backup
		secret.Locked
		Password string `json:"password"` // of an encrypted backup; the file itself has no such field
	}
	// a backup may come from a version that had other settings, so what is not known is left out
	if !decodedMode(w, json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBackup)), &req, false) {
		return
	}
	b := req.Backup
	if b.Product == "Logbell" && b.Format == formatLocked {
		plain, err := req.Unlock(req.Password)
		if err != nil {
			httpErr(w, err.Error())
			return
		}
		b = Backup{}
		if err := json.Unmarshal(plain, &b); err != nil {
			httpErr(w, "the encrypted backup holds no backup: "+err.Error())
			return
		}
	}
	if b.Product != "Logbell" || b.Format != formatPlain {
		httpErr(w, "not a Logbell backup file, or an unsupported version")
		return
	}
	plain, err := s.Settings.Unseal(b.Settings)
	if err != nil {
		httpErr(w, err.Error())
		return
	}
	if err := store.CheckSilenceSettings(b.Silence); err != nil {
		httpErr(w, err.Error())
		return
	}
	devices := s.PortMon != nil && b.PortMon != nil
	if devices {
		if b.PortMon, err = s.PortMon.Import(b.PortMon); err != nil {
			httpErr(w, err.Error())
			return
		}
	}
	if err := s.applySettings(plain, []byte(b.WebCert), []byte(b.WebKey)); err != nil {
		httpErr(w, err.Error())
		return
	}
	notes := []string{}
	if s.Unseen != nil {
		if err := s.switchUnseen(plain.Unseen); err != nil {
			notes = append(notes, "the watch for never-seen logs is off: "+err.Error())
		}
	}
	if s.Receiver != nil {
		notes = append(notes, s.Receiver.Apply()...)
	}
	if devices {
		s.portsMu.Lock()
		err := s.PortMon.Save(b.PortMon)
		s.portsMu.Unlock()
		if err != nil {
			httpErr(w, "the configuration was restored but the SNMP devices were not: "+err.Error())
			return
		}
	}
	if err := s.Store.RestoreHandling(b.Mutes, b.Acks, time.Now()); err != nil {
		httpErr(w, "the configuration was restored but the maintenance windows were not: "+err.Error())
		return
	}
	if err := s.Store.RestoreSilenceSettings(b.Silence, time.Now()); err != nil {
		httpErr(w, "the configuration was restored but the silence settings of the sources were not: "+err.Error())
		return
	}
	users := false
	if len(b.Users) > 0 {
		if err := s.Auth.Import(b.Users); err != nil {
			httpErr(w, "the configuration was restored but the accounts were not: "+err.Error())
			return
		}
		users = true
		s.setCookie(w, "", -1)
	}
	writeJSON(w, map[string]any{"settings": true, "users": users, "portmon": devices, "notes": notes})
}

// applySettings validates and replaces the whole settings document, then hot-reloads it into each module. An uploaded
// certificate of the console comes with it if the backup has one.
func (s *Server) applySettings(n settings.Settings, cert, key []byte) error {
	if err := rules.NewEngine().Load(n.Rules); err != nil {
		return err
	}
	s.editMu.Lock()
	defer s.editMu.Unlock()
	got, err := s.Settings.Replace(n)
	if err != nil {
		return errors.New("invalid configuration: " + err.Error())
	}
	if err := s.Engine.Load(got.Rules); err != nil {
		return err
	}
	s.Store.SyncRules(got.Rules, time.Now())
	if s.FileTailer != nil {
		fw := settings.FileWatch{}
		if got.FileWatch != nil {
			fw = *got.FileWatch
		}
		s.FileTailer.Reload(fw.Enabled, fw.Paths)
	}
	if s.OnDigestChange != nil {
		d := settings.DefaultDigest()
		if got.Digest != nil {
			d = *got.Digest
		}
		s.OnDigestChange(d)
	}
	// The Web HTTPS settings in the backup take effect too; if the certificate files are not in the backup (e.g. an upload restored onto a new machine),
	// keep the current mode and warn on the System page; after a restart it falls back to self-signed and never locks out the console.
	if s.WebTLS != nil && !s.WebTLS.Locked && got.WebTLS != nil {
		install := s.WebTLS.apply
		if len(cert) > 0 {
			install = func(c settings.WebTLS, cert, key []byte) error {
				return s.WebTLS.ApplyAndSave(s.Settings, c, cert, key)
			}
		}
		if err := install(*got.WebTLS, cert, key); err != nil {
			s.WebTLS.mu.Lock()
			s.WebTLS.warnings = append(s.WebTLS.warnings, "the HTTPS setting in the backup cannot be enabled (certificate files are not part of the backup); the current mode is kept: "+err.Error())
			s.WebTLS.mu.Unlock()
		}
	}
	return nil
}
