package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/route66traffic66-star/logbell/internal/settings"
)

// WebTLSManager manages the web console HTTPS mode, with hot switching on the same port:
// one listener tells TLS (0x16) from plain HTTP by the first byte, a mode switch affects only new connections,
// and established connections are unaffected. Modes: off = HTTP only / self = self-signed / upload = uploaded certificate /
// acme = Let's Encrypt automatic certificate. When a startup flag sets it explicitly the manager is Locked: the web UI can view but not change it.
type WebTLSManager struct {
	dir        string // data directory: self-signed/uploaded certificates and the ACME cache all live here
	Locked     bool
	LockReason string

	mu       sync.RWMutex
	cur      settings.WebTLS
	cert     *tls.Certificate // current self/upload certificate
	certPEM  []byte           // current certificate PEM (for download; empty for acme, read from cache after issuance)
	acme     *autocert.Manager
	warnings []string
}

// NewWebTLSManager builds a manager from the initial settings. A nil initial means it was never set in the web UI:
// keep the command-line behaviour -- self-signed by default (as in old versions, no sudden switch).
func NewWebTLSManager(dir string, initial *settings.WebTLS, locked bool, lockReason string) (*WebTLSManager, error) {
	m := &WebTLSManager{dir: dir, Locked: locked, LockReason: lockReason}
	cur := settings.WebTLS{Mode: "self"}
	if initial != nil {
		cur = *initial
	}
	if err := m.apply(cur, nil, nil); err != nil {
		// The saved settings cannot be used on this machine (e.g. a backup restored upload but the certificate files are absent):
		// fall back to self-signed and say so plainly; never let the console fail to start.
		log.Printf("Warning: the saved web HTTPS setting (%s) cannot be enabled: %v. A self-signed certificate is used for now; configure it again on the System page", cur.Mode, err)
		if err := m.apply(settings.WebTLS{Mode: "self"}, nil, nil); err != nil {
			return nil, err
		}
		m.warnings = append(m.warnings, "the saved HTTPS setting cannot be enabled; a self-signed certificate is used for now: "+err.Error())
	}
	return m, nil
}

// NewLockedWebTLSManager is for the startup-flag-locked case: certPEM/keyPEM hold the -cert/-key contents (upload),
// empty when mode=off.
func NewLockedWebTLSManager(dir, mode string, certPEM, keyPEM []byte, reason string) (*WebTLSManager, error) {
	m := &WebTLSManager{dir: dir, Locked: true, LockReason: reason}
	cur := settings.WebTLS{Mode: mode, Redirect: mode == "upload"}
	if err := m.apply(cur, certPEM, keyPEM); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *WebTLSManager) uploadPaths() (string, string) {
	return filepath.Join(m.dir, "web-tls-upload.crt"), filepath.Join(m.dir, "web-tls-upload.key")
}

// apply installs a mode on the manager (without writing settings.json). Non-empty certPEM/keyPEM are a newly uploaded certificate.
func (m *WebTLSManager) apply(cur settings.WebTLS, certPEM, keyPEM []byte) error {
	cur, err := settings.NormalizeWebTLS(cur)
	if err != nil {
		return err
	}
	var cert *tls.Certificate
	var pemBytes []byte
	var acmeMgr *autocert.Manager
	var warnings []string
	switch cur.Mode {
	case "off":
	case "self":
		cf, kf, err := SelfSigned(m.dir)
		if err != nil {
			return fmt.Errorf("cannot generate a self-signed certificate: %w", err)
		}
		c, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			return fmt.Errorf("cannot read the self-signed certificate: %w", err)
		}
		cert = &c
		if pemBytes, err = os.ReadFile(cf); err != nil {
			return fmt.Errorf("cannot read the self-signed certificate: %w", err)
		}
	case "upload":
		if len(certPEM) == 0 { // no new certificate sent: use the saved uploaded certificate
			cf, kf := m.uploadPaths()
			var err error
			if certPEM, err = os.ReadFile(cf); err != nil {
				return fmt.Errorf("no certificate has been uploaded yet; upload a certificate and private key (PEM) first")
			}
			if keyPEM, err = os.ReadFile(kf); err != nil {
				return fmt.Errorf("the saved uploaded private key cannot be read; upload the certificate and private key again")
			}
		}
		c, w, err := validateUploadedCert(certPEM, keyPEM, time.Now())
		if err != nil {
			return err
		}
		cert, warnings, pemBytes = c, w, certPEM
	case "acme":
		cache := filepath.Join(m.dir, "acme-cache")
		if err := os.MkdirAll(cache, 0o700); err != nil {
			return fmt.Errorf("cannot create the ACME cache directory: %w", err)
		}
		if err := os.Chmod(cache, 0o700); err != nil { // MkdirAll leaves an existing directory's mode alone
			return fmt.Errorf("cannot set permissions on the ACME cache directory: %w", err)
		}
		acmeMgr = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(cache),
			HostPolicy: autocert.HostWhitelist(cur.Domain),
			Email:      cur.Email,
		}
	}
	m.mu.Lock()
	m.cur, m.cert, m.certPEM, m.acme, m.warnings = cur, cert, pemBytes, acmeMgr, warnings
	m.mu.Unlock()
	return nil
}

// Current returns the settings currently in effect.
func (m *WebTLSManager) Current() settings.WebTLS {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cur
}

// leaf is the certificate that browsers get, nil without HTTPS and in acme mode.
func (m *WebTLSManager) leaf() *x509.Certificate {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil
	}
	return m.cert.Leaf
}

// HTTPS reports whether HTTPS is currently in use (decides cookie Secure).
func (m *WebTLSManager) HTTPS() bool { return m.Current().Mode != "off" }

// HSTS is sent only with a real certificate (upload/acme) and redirect enabled: HSTS with a self-signed certificate would lock users
// onto an untrusted certificate, and browsers would still refuse plain HTTP after HTTPS is turned off.
func (m *WebTLSManager) HSTS() bool {
	c := m.Current()
	return (c.Mode == "upload" || c.Mode == "acme") && c.Redirect
}

// validateUploadedCert validates an uploaded certificate + private key: pairing, validity period, weak keys rejected;
// a missing SAN and the like only warn. Returns a ready-to-use certificate and the warnings.
func validateUploadedCert(certPEM, keyPEM []byte, now time.Time) (*tls.Certificate, []string, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate and private key do not match or are not PEM (certificate -----BEGIN CERTIFICATE-----, private key -----BEGIN ... PRIVATE KEY-----): %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("cannot parse the certificate: %w", err)
	}
	cert.Leaf = leaf
	if now.Before(leaf.NotBefore) {
		return nil, nil, fmt.Errorf("the certificate is not yet valid (from %s); check the server clock or use another certificate", leaf.NotBefore.Format("2006-01-02 15:04"))
	}
	if now.After(leaf.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate has expired (at %s); use one that is still valid", leaf.NotAfter.Format("2006-01-02 15:04"))
	}
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, nil, fmt.Errorf("the RSA key has only %d bits, which is too weak (at least 2048); reissue the certificate", pub.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize < 256 {
			return nil, nil, fmt.Errorf("the elliptic curve key is too weak (at least P-256); reissue the certificate")
		}
	default:
		return nil, nil, fmt.Errorf("unsupported certificate public key type %T; use an RSA 2048+ or ECDSA P-256+ certificate", leaf.PublicKey)
	}
	var warnings []string
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		warnings = append(warnings, "the certificate has no SAN (domain or IP list) and modern browsers will reject it; reissue it with a SAN")
	}
	if leaf.NotAfter.Sub(now) < 30*24*time.Hour {
		warnings = append(warnings, fmt.Sprintf("the certificate expires on %s (in less than 30 days); renew it in advance", leaf.NotAfter.Format("2006-01-02")))
	}
	return &cert, warnings, nil
}

// getCertificate is the certificate source during the TLS handshake: acme delegates to autocert (automatic issuance/renewal),
// other modes return the current certificate. New handshakes use the new certificate immediately after a mode switch.
func (m *WebTLSManager) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	mode, cert, acmeMgr := m.cur.Mode, m.cert, m.acme
	m.mu.RUnlock()
	if mode == "acme" && acmeMgr != nil {
		return acmeMgr.GetCertificate(hello)
	}
	if cert == nil {
		return nil, fmt.Errorf("no certificate is available for the current mode %s", mode)
	}
	return cert, nil
}

func (m *WebTLSManager) tlsConfig() *tls.Config {
	cfg := TLSConfig()
	cfg.GetCertificate = m.getCertificate
	cfg.NextProtos = []string{"h2", "http/1.1", acme.ALPNProto} // acme-tls/1 for Let's Encrypt TLS-ALPN validation
	return cfg
}

// Listener wraps the underlying listener, providing same-port HTTP/HTTPS coexistence and hot switching.
func (m *WebTLSManager) Listener(inner net.Listener) net.Listener {
	l := &sniffListener{Listener: inner, m: m, ready: make(chan net.Conn), failed: make(chan error), closed: make(chan struct{}), silent: map[net.Conn]bool{}, slots: make(chan struct{}, maxSniffing)}
	go l.run()
	return l
}

// sniffListener looks at the first byte of every connection. Each one is waited for by itself: a connection that says
// nothing must not keep the others waiting.
// maxSniffing bounds how many connections are being looked at at once. Each holds a file descriptor while it is
// waited for, so without a bound they could use up the descriptors of the whole program, log receiving included.
const maxSniffing = 256

type sniffListener struct {
	net.Listener
	m      *WebTLSManager
	ready  chan net.Conn
	failed chan error
	closed chan struct{}
	slots  chan struct{}

	mu     sync.Mutex
	done   bool              // closed is closed
	silent map[net.Conn]bool // accepted, and not said anything yet
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

func (l *sniffListener) run() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			// http.Server pauses after a temporary failure and asks again; not before that is the next one looked for.
			select {
			case l.failed <- err:
				continue
			case <-l.closed:
				return
			}
		}
		select {
		case l.slots <- struct{}{}:
		default:
			_ = conn.Close() // too many are being looked at already; the sender can come back
			continue
		}
		if l.hold(conn) {
			go l.sniff(conn)
		} else {
			<-l.slots
		}
	}
}

// hold notes a connection that has not said anything yet, so that Close reaches it.
func (l *sniffListener) hold(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		_ = conn.Close() // shutting down; nothing was exchanged on it
		return false
	}
	l.silent[conn] = true
	return true
}

// sniff reads the first byte and routes. Connections answered directly (redirect / explanation page / ACME HTTP validation)
// are handled and closed here; the rest go to http.Server.
func (l *sniffListener) sniff(conn net.Conn) {
	defer func() { <-l.slots }()
	c, handled := l.m.sniff(conn)
	l.mu.Lock()
	delete(l.silent, conn)
	l.mu.Unlock()
	if handled {
		return
	}
	select {
	case l.ready <- c:
	case <-l.closed:
		_ = conn.Close() // shutting down; the request was not read
	}
}

// Accept returns the next connection that is meant for http.Server.
func (l *sniffListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.failed:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close stops listening and drops the connections that http.Server does not know of.
func (l *sniffListener) Close() error {
	l.mu.Lock()
	if !l.done {
		l.done = true
		close(l.closed)
		for c := range l.silent {
			_ = c.Close() // nothing was read from it yet
		}
	}
	l.mu.Unlock()
	return l.Listener.Close()
}

func (m *WebTLSManager) sniff(conn net.Conn) (net.Conn, bool) {
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		_ = conn.Close() // a connection without a deadline could hold a slot forever
		return nil, true
	}
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close() // the request was answered or never arrived; nothing is pending
		return nil, true
	}
	cur := m.Current()
	isTLS := first[0] == 0x16 // first byte of a TLS ClientHello
	switch {
	case cur.Mode == "off" && isTLS:
		// Plain mode receiving an HTTPS request: answer with a plain-text explanation (browsers show a connection error,
		// but curl/logs show the reason) instead of silently hanging up.
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second)) // best effort: the connection is closed right after
		hint := "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n" +
			"Logbell currently serves HTTP only (HTTPS is disabled). Use an http:// address, or re-enable HTTPS on the System page.\r\n"
		_, _ = io.WriteString(conn, hint) // best-effort explanation before hanging up; the connection is closed right after
		_ = conn.Close()                  // the request was answered or never arrived; nothing is pending
		return nil, true
	case cur.Mode == "off":
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			_ = conn.Close() // the connection is already broken
			return nil, true
		}
		return &bufferedConn{Conn: conn, r: br}, false
	case isTLS:
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			_ = conn.Close() // the connection is already broken
			return nil, true
		}
		return tls.Server(&bufferedConn{Conn: conn, r: br}, m.tlsConfig()), false
	default:
		// HTTPS mode receiving plain HTTP: ACME validation first, then redirect or an explanation page per settings.
		m.servePlain(conn, br, cur)
		_ = conn.Close() // the request was answered or never arrived; nothing is pending
		return nil, true
	}
}

// servePlain handles plain requests in HTTPS mode: read the request line and Host,
// hand ACME HTTP-01 validation to autocert; with redirect enabled, 308 to https:// same host and path;
// otherwise answer with an explanation page giving the https address.
func (m *WebTLSManager) servePlain(conn net.Conn, br *bufio.Reader, cur settings.WebTLS) {
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if cur.Mode == "acme" && strings.HasPrefix(req.URL.Path, "/.well-known/acme-challenge/") {
		m.mu.RLock()
		mgr := m.acme
		m.mu.RUnlock()
		if mgr != nil {
			rw := &connResponseWriter{conn: conn, header: http.Header{}}
			mgr.HTTPHandler(nil).ServeHTTP(rw, req)
			rw.finish()
			return
		}
	}
	host := safePlainHost(req.Host, conn.LocalAddr().String())
	httpsURL := safeHTTPSURL(host, req.URL)
	rw := &connResponseWriter{conn: conn, header: http.Header{}}
	secHeaders(rw, false)
	if cur.Redirect {
		rw.Header().Set("Location", httpsURL)
		rw.WriteHeader(http.StatusPermanentRedirect)
		rw.finish()
		return
	}
	esc := html.EscapeString(httpsURL)
	body := fmt.Sprintf("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>HTTPS required</title>"+
		"<body style=\"font-family:sans-serif;margin:3em\"><h1>Use HTTPS to access Logbell</h1>"+
		"<p>HTTPS is enabled for the console; plain HTTP is not served.</p><p><a href=\"%s\">%s</a></p></body></html>", esc, esc)
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(http.StatusBadRequest)
	_, _ = rw.Write([]byte(body)) // the connection is closing either way; a failed write has nowhere to be reported
	rw.finish()
}

// safePlainHost validates req.Host as an RFC 3986 host[:port] without userinfo,
// path delimiters, or control characters; invalid values fall back to localAddr.
func safePlainHost(raw, fallback string) string {
	if raw == "" || len(raw) > 255 {
		return fallback
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("/\\@?#<>\"'", rune(c)) {
			return fallback
		}
	}
	h := raw
	if strings.HasPrefix(raw, "[") {
		if host, port, err := net.SplitHostPort(raw); err == nil {
			if !validPort(port) || net.ParseIP(host) == nil {
				return fallback
			}
			return raw
		}
		if strings.HasSuffix(raw, "]") && net.ParseIP(raw[1:len(raw)-1]) != nil {
			return raw
		}
		return fallback
	}
	if strings.Count(raw, ":") == 1 {
		host, port, err := net.SplitHostPort(raw)
		if err != nil || !validPort(port) {
			return fallback
		}
		h = host
	} else if strings.Contains(raw, ":") {
		return fallback
	}
	if net.ParseIP(h) != nil || validDNSName(h) {
		return raw
	}
	return fallback
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

func validDNSName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func safeHTTPSURL(host string, reqURL *url.URL) string {
	p := "/"
	if reqURL != nil {
		clean := strings.TrimLeft(reqURL.Path, "/\\")
		if clean != "" {
			p = "/" + clean
		}
	}
	u := &url.URL{Scheme: "https", Host: host, Path: p}
	if reqURL != nil && reqURL.RawQuery != "" {
		var b strings.Builder
		for i := 0; i < len(reqURL.RawQuery); i++ {
			c := reqURL.RawQuery[i]
			if c > 0x20 && c < 0x7f && c != '"' && c != '\'' && c != '<' && c != '>' {
				b.WriteByte(c)
			}
		}
		u.RawQuery = b.String()
	}
	return u.String()
}

// connResponseWriter writes the autocert HTTP validation response back to the raw connection.
type connResponseWriter struct {
	conn   net.Conn
	header http.Header
	code   int
	body   bytes.Buffer
}

func (w *connResponseWriter) Header() http.Header         { return w.header }
func (w *connResponseWriter) WriteHeader(code int)        { w.code = code }
func (w *connResponseWriter) Write(b []byte) (int, error) { return w.body.Write(b) }
func (w *connResponseWriter) finish() {
	if w.code == 0 {
		w.code = 200
	}
	fmt.Fprintf(w.conn, "HTTP/1.1 %d %s\r\n", w.code, http.StatusText(w.code))
	_ = w.header.Write(w.conn) // best effort on a one-shot connection; fmt writes around it are unchecked too
	fmt.Fprintf(w.conn, "Content-Length: %d\r\nConnection: close\r\n\r\n", w.body.Len())
	_, _ = w.conn.Write(w.body.Bytes()) // best effort on a one-shot connection that closes next
}

// CertInfo summarises the current certificate (for display on the page).
type CertInfo struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	DNSNames    []string `json:"dns_names,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	NotAfter    string   `json:"not_after"`
	Fingerprint string   `json:"fingerprint"` // SHA-256, colon-separated
	SelfSigned  bool     `json:"self_signed"`
}

func certInfo(leaf *x509.Certificate) *CertInfo {
	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	ips := make([]string, len(leaf.IPAddresses))
	for i, ip := range leaf.IPAddresses {
		ips[i] = ip.String()
	}
	return &CertInfo{
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(),
		DNSNames: leaf.DNSNames, IPAddresses: ips,
		NotAfter:    leaf.NotAfter.Format(time.RFC3339),
		Fingerprint: strings.Join(parts, ":"),
		SelfSigned:  bytes.Equal(leaf.RawSubject, leaf.RawIssuer),
	}
}

// Status returns the full state for API display.
func (m *WebTLSManager) Status() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]any{
		"mode": m.cur.Mode, "domain": m.cur.Domain, "email": m.cur.Email,
		"redirect": m.cur.Redirect, "locked": m.Locked, "lock_reason": m.LockReason,
		"warnings": m.warnings,
	}
	if m.cert != nil && m.cert.Leaf != nil {
		out["cert"] = certInfo(m.cert.Leaf)
	} else if m.cur.Mode == "acme" {
		if leaf := m.acmeCachedLeaf(); leaf != nil {
			out["cert"] = certInfo(leaf)
		}
	}
	return out
}

// acmeCachedLeaf reads the issued certificate from the autocert cache (nil if none was ever issued).
func (m *WebTLSManager) acmeCachedLeaf() *x509.Certificate {
	if m.acme == nil {
		return nil
	}
	data, err := m.acme.Cache.Get(context.Background(), m.cur.Domain)
	if err != nil {
		return nil
	}
	// autocert cache format: private key PEM and certificate chain PEM concatenated
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				return leaf
			}
			return nil
		}
	}
}

// CertPEM returns the current certificate PEM (to download and import as trusted). Nil when acme has not issued yet.
func (m *WebTLSManager) CertPEM() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.certPEM) > 0 {
		return m.certPEM
	}
	if leaf := m.acmeCachedLeaf(); leaf != nil {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	}
	return nil
}

// writeAtomic writes a temp file then renames it, with permissions set in one go.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil { // WriteFile leaves an existing file's mode alone
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

// uploaded returns the certificate and key that were uploaded, if that is what the console uses.
func (m *WebTLSManager) uploaded() (cert, key string) {
	if m.Current().Mode != "upload" {
		return "", ""
	}
	cf, kf := m.uploadPaths()
	c, err := os.ReadFile(cf)
	if err != nil {
		return "", ""
	}
	k, err := os.ReadFile(kf)
	if err != nil {
		return "", ""
	}
	return string(c), string(k)
}

// ApplyAndSave is the full web-save path: validate -> write the uploaded certificate to disk (rolling back old files on failure) ->
// write settings.json -> hot switch. If any step fails, the mode in effect is unchanged.
func (m *WebTLSManager) ApplyAndSave(store *settings.Store, cur settings.WebTLS, certPEM, keyPEM []byte) error {
	if m.Locked {
		return fmt.Errorf("the HTTPS mode is locked by a start option (%s) and cannot be changed here; remove the option and restart to configure it in the console", m.LockReason)
	}
	cur, err := settings.NormalizeWebTLS(cur)
	if err != nil {
		return err
	}
	// Validate fully first (including the certificate); touch no files until it is known to install
	probe := &WebTLSManager{dir: m.dir}
	if err := probe.apply(cur, certPEM, keyPEM); err != nil {
		return err
	}
	// Write the uploaded certificate to disk: back up the old files first, restore them if writing or saving fails
	var restore func() error
	if cur.Mode == "upload" && len(certPEM) > 0 {
		cf, kf := m.uploadPaths()
		oldCert, certErr := os.ReadFile(cf)
		oldKey, keyErr := os.ReadFile(kf)
		restore = func() error {
			var errs []error
			if certErr == nil {
				errs = append(errs, writeAtomic(cf, oldCert, 0o644))
			} else if err := os.Remove(cf); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			if keyErr == nil {
				errs = append(errs, writeAtomic(kf, oldKey, 0o600))
			} else if err := os.Remove(kf); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			if err := errors.Join(errs...); err != nil {
				return fmt.Errorf("cannot restore the previous certificate files: %w", err)
			}
			return nil
		}
		if err := writeAtomic(cf, certPEM, 0o644); err != nil {
			return errors.Join(fmt.Errorf("cannot save the uploaded certificate: %w", err), restore())
		}
		if err := writeAtomic(kf, keyPEM, 0o600); err != nil {
			return errors.Join(fmt.Errorf("cannot save the uploaded private key: %w", err), restore())
		}
	}
	old := m.Current()
	if err := store.SetWebTLS(cur); err != nil {
		err = fmt.Errorf("cannot save the HTTPS setting: %w", err)
		if restore != nil {
			err = errors.Join(err, restore())
		}
		return err
	}
	if err := m.apply(cur, certPEM, keyPEM); err != nil {
		// In theory probe already verified this; if it really fails, roll back both settings and files
		if rerr := store.SetWebTLS(old); rerr != nil {
			err = errors.Join(err, fmt.Errorf("cannot restore the previous HTTPS setting: %w", rerr))
		}
		if restore != nil {
			err = errors.Join(err, restore())
		}
		return err
	}
	return nil
}

// --- HTTP API (admin) ---

type webTLSRequest struct {
	settings.WebTLS
	CertPEM string `json:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty"`
}

func (s *Server) getWebTLS(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	writeJSON(w, s.WebTLS.Status())
}

func (s *Server) putWebTLS(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	var req webTLSRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.WebTLS.ApplyAndSave(s.Settings, req.WebTLS, []byte(req.CertPEM), []byte(req.KeyPEM)); err != nil {
		httpErr(w, err.Error())
		return
	}
	writeJSON(w, s.WebTLS.Status())
}

func (s *Server) downloadWebTLSCert(w http.ResponseWriter, r *http.Request) {
	if s.WebTLS == nil {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "web HTTPS management is not enabled")
		return
	}
	pemBytes := s.WebTLS.CertPEM()
	if len(pemBytes) == 0 {
		jsonErr(w, http.StatusNotFound, ErrNotFound, "the current mode has no downloadable certificate yet (an ACME certificate exists only after issuance)")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="logbell-web-tls.crt"`)
	w.Write(pemBytes)
}
