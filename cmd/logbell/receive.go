package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"sync"

	"github.com/route66traffic66-star/logbell/internal/settings"
	"github.com/route66traffic66-star/logbell/internal/syslog"
	"github.com/route66traffic66-star/logbell/internal/web"
)

// receiver owns the ports Syslog arrives on: UDP and TCP on one address, TLS on another. The console can change both
// while the program runs. What cannot be opened is refused, and what was in use before stays in use.
type receiver struct {
	ctx               context.Context // ends when the program stops
	cfg               *settings.Store
	pipe              *syslog.Pipeline
	inputs            *web.Inputs
	fatal             func(error)
	dataDir           string
	certFile, keyFile string // empty: the self-signed certificate
	initial           string // where to listen while no address is saved
	locked            bool   // the startup flag or environment variable gives the address

	mu     sync.Mutex
	addr   string     // the address of UDP and TCP
	saved  string     // the saved address it came from
	udp    net.Addr   // where UDP is received; nil when it is not
	plain  *listening // nil when the port could not be opened
	secure *listening // nil when TLS is off or could not be started
	tls    settings.SyslogTLS
	tlsAt  string // the address of TLS
}

// listening is a set of open ports and the goroutine that serves them.
type listening struct {
	stop context.CancelFunc
	done chan struct{}
}

// end closes the ports and the connections to them, and waits until nothing reads from them any more.
func (l *listening) end() {
	if l != nil {
		l.stop()
		<-l.done
	}
}

// listen runs serve until the program stops or the returned listening ends.
func (r *receiver) listen(serve func(context.Context)) *listening {
	ctx, stop := context.WithCancel(r.ctx)
	l := &listening{stop: stop, done: make(chan struct{})}
	go func() {
		defer close(l.done)
		defer stop()
		serve(ctx)
	}()
	return l
}

// start serves the UDP and TCP ports that startup opened (none if pc is nil, busy says why), and opens the TLS port.
func (r *receiver) start(addr string, pc net.PacketConn, ln net.Listener, busy string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.saved = r.cfg.Get().SyslogAddr
	r.addr = addr
	if pc != nil && ln != nil {
		r.serve(addr, pc, ln)
	} else {
		r.inputs.Set(web.Input{Name: "syslog", Addr: addr, Detail: busy})
	}
	_ = r.startTLS(savedTLS(r.cfg)) // shown on the System page
}

func (r *receiver) serve(addr string, pc net.PacketConn, ln net.Listener) {
	r.addr, r.udp = addr, pc.LocalAddr()
	r.plain = r.listen(func(ctx context.Context) {
		if err := syslog.ServeListeners(ctx, addr, pc, ln, r.pipe); err != nil && ctx.Err() == nil {
			r.fatal(fmt.Errorf("reception interrupted (syslog): %w", err))
		}
	})
	r.inputs.Set(web.Input{Name: "syslog", Addr: addr})
}

// UDP returns where UDP Syslog is received, or nil.
func (r *receiver) UDP() net.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udp
}

// Locked tells whether the startup flag or environment variable gives the address, so that a saved one is not used.
func (r *receiver) Locked() bool { return r.locked }

// SetAddr moves UDP and TCP reception to v and saves it. Devices that are connected over TCP have to connect again.
func (r *receiver) SetAddr(v string) error {
	v, err := settings.NormalizeSyslogAddr(v)
	if err != nil {
		return err
	}
	if r.locked {
		return r.cfg.SetSyslogAddr(v)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.move(v, func() error { return r.cfg.SetSyslogAddr(v) })
}

// move opens the saved address v (empty: the initial one), calls keep, and closes the ports used before. If anything
// fails they are used on.
func (r *receiver) move(v string, keep func() error) error {
	addr, old := v, r.addr
	if addr == "" {
		addr = r.initial
	}
	if r.plain != nil && addr == old {
		if err := keep(); err != nil {
			return err
		}
		r.saved = v
		return nil
	}
	had := r.plain != nil
	pc, ln, err := syslog.Listen(addr)
	if err != nil && had && addrInUse(err) && port(addr) == port(old) {
		// it is this program that holds the port, on another address of this machine
		r.plain.end()
		r.plain, r.udp = nil, nil
		pc, ln, err = syslog.Listen(addr)
	}
	if err != nil {
		err = listenErr("Syslog", addr, err)
	} else if err = keep(); err != nil {
		_ = pc.Close() // not used yet; the error of keep is returned
		_ = ln.Close() // the same
	}
	if err != nil {
		if had && r.plain == nil {
			r.reopen(old)
		}
		return err
	}
	r.plain.end()
	r.saved = v
	r.serve(addr, pc, ln)
	if at := r.tlsAddr(r.tls); r.secure != nil && at != r.tlsAt {
		_ = r.startTLS(r.tls) // it follows the host that Syslog listens on; a failure is shown on the System page
	}
	return nil
}

// reopen takes back the address that was closed for a move that failed.
func (r *receiver) reopen(addr string) {
	pc, ln, err := syslog.Listen(addr)
	if err != nil {
		log.Printf("Critical: Syslog is no longer received: %v", listenErr("Syslog", addr, err))
		r.inputs.Set(web.Input{Name: "syslog", Addr: addr, Detail: "Not started: " + err.Error()})
		return
	}
	r.serve(addr, pc, ln)
}

func port(addr string) string {
	_, p, _ := net.SplitHostPort(addr) // both addresses were listened on or checked before
	return p
}

// SetTLS changes how Syslog over TLS is received and saves it. Devices that are connected have to connect again, so
// that a certificate that is now required is asked of them too.
func (r *receiver) SetTLS(v settings.SyslogTLS) error {
	v, err := v.Check()
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.tls
	if v == old && (r.secure != nil || v.Disabled) {
		return r.cfg.SetSyslogTLS(v)
	}
	conf, err := r.tlsConfig(v)
	if err != nil {
		return err
	}
	if err = r.openTLS(v, conf); err != nil {
		err = listenErr("Syslog over TLS", r.tlsAddr(v), err)
	} else {
		err = r.cfg.SetSyslogTLS(v)
	}
	if err != nil {
		_ = r.startTLS(old) // shown on the System page; the reason of the change that failed is returned
	}
	return err
}

// Apply uses the settings that were just saved as a whole, from a backup, and says what of them cannot be used here.
func (r *receiver) Apply() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var notes []string
	if v, before := r.cfg.Get().SyslogAddr, r.saved; !r.locked && v != before {
		if err := r.move(v, func() error { return nil }); err != nil {
			// the program would not start with it, so the address in use is what is saved
			notes = append(notes, fmt.Sprintf("The receive address in the backup is not used, %s stays: %v", r.addr, err))
			if err := r.cfg.SetSyslogAddr(before); err != nil {
				notes = append(notes, "It could not be saved: "+err.Error())
			}
		}
	}
	if v := savedTLS(r.cfg); v != r.tls || r.secure == nil && !v.Disabled {
		if err := r.startTLS(v); err != nil {
			notes = append(notes, "Syslog over TLS is not received: "+err.Error())
		}
	}
	return notes
}

func savedTLS(cfg *settings.Store) settings.SyslogTLS {
	if v := cfg.Get().SyslogTLS; v != nil {
		return *v
	}
	return settings.SyslogTLS{}
}

// startTLS starts Syslog over TLS (on by default, port 6514, zero flags). If the port is taken or the certificate or CA
// has a problem, only this path is missing, stated plainly in the log and on the System page; UDP and TCP go on as usual.
func (r *receiver) startTLS(v settings.SyslogTLS) error {
	conf, err := r.tlsConfig(v)
	if err == nil {
		err = r.openTLS(v, conf)
	}
	if err != nil {
		r.secure.end()
		r.secure, r.tls = nil, v
		at := r.tlsAddr(v)
		log.Printf("Critical: syslog TLS receiver not started (%s): %v. UDP and TCP reception are unaffected; change the port or disable it on the System page", at, err)
		r.inputs.Set(web.Input{Name: "syslog-tls", Addr: at, MTLS: v.RequireClient, Detail: "Not started: " + err.Error()})
	}
	return err
}

func (r *receiver) tlsAddr(v settings.SyslogTLS) string {
	if v.Addr != "" {
		return v.Addr
	}
	return syslog.TLSAddr(r.addr)
}

// tlsConfig reads the certificates. The server certificate is the console's (self-signed or -cert/-key); with web HTTPS
// off, a self-signed one is still generated for TLS reception.
func (r *receiver) tlsConfig(v settings.SyslogTLS) (*tls.Config, error) {
	if v.Disabled {
		return nil, nil
	}
	certFile, keyFile := r.certFile, r.keyFile
	if certFile == "" || keyFile == "" {
		var err error
		if certFile, keyFile, err = web.SelfSigned(r.dataDir); err != nil {
			return nil, err
		}
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return syslog.ServerTLSConfig(cert, v.ClientCA, v.RequireClient)
}

// openTLS ends what is received over TLS now and opens the port again as v says.
func (r *receiver) openTLS(v settings.SyslogTLS, conf *tls.Config) error {
	r.secure.end()
	r.secure = nil
	if v.Disabled {
		r.tls, r.tlsAt = v, ""
		r.inputs.Set(web.Input{Name: "syslog-tls", Detail: "Disabled"})
		return nil
	}
	at := r.tlsAddr(v)
	raw, err := syslog.ListenTCP(at)
	if err != nil {
		return err
	}
	ln := tls.NewListener(raw, conf)
	if err != nil {
		return err
	}
	fp := syslog.CertFingerprint(conf.Certificates[0])
	log.Printf("Syslog TLS receiver started: %s (certificate SHA-256 fingerprint %s%s)", at, fp,
		map[bool]string{true: ", client certificate required", false: ""}[v.RequireClient])
	r.tls, r.tlsAt = v, at
	r.secure = r.listen(func(ctx context.Context) {
		if err := syslog.ServeTLS(ctx, ln, r.pipe); err != nil {
			log.Printf("Syslog TLS receiver stopped: %v", err)
		}
	})
	r.inputs.Set(web.Input{Name: "syslog-tls", Addr: at, MTLS: v.RequireClient, Fingerprint: fp, Cert: conf.Certificates[0].Leaf})
	return nil
}
