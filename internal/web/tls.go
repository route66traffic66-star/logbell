package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/route66traffic66-star/logbell/internal/health"
	"github.com/route66traffic66-star/logbell/internal/syslog"
)

// TLSConfig allows only TLS 1.2+ and forward-secret AEAD suites (per NIST SP 800-52r2 / BSI TR-02102-2).
func TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305}}
}

const (
	ownCertOrg = "Logbell self-signed"
	certSoon   = 30 * 24 * time.Hour // how long before its end a certificate is reported
)

// SelfSigned returns the self-signed certificate in the data directory, generating it if absent (ECDSA P-256, valid 2 years).
// One of its own that cannot be used, as a power failure during the first start can leave it, or that has expired is
// set aside, and a new one is made. A certificate that somebody else issued is never replaced: when it is damaged the
// start fails and says so, instead of quietly going on with a self-signed one and a different fingerprint.
func SelfSigned(dir string) (cert, key string, err error) {
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	now := time.Now()
	why, err := certTrouble(cert, key, now)
	if err != nil {
		return "", "", err
	}
	if why == "" {
		return cert, key, nil
	}
	_, keyErr := os.Stat(key)
	renewed := why != noCert || keyErr == nil // a key without its certificate is kept, not written over
	if renewed {
		for _, f := range []string{cert, key} {
			aside := f + ".replaced-" + now.Format("20060102-150405")
			for n := 2; ; n++ {
				if _, err := os.Lstat(aside); errors.Is(err, os.ErrNotExist) {
					break
				}
				aside = f + ".replaced-" + now.Format("20060102-150405") + "-" + strconv.Itoa(n)
			}
			if err := os.Rename(f, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
				return "", "", err
			}
		}
	}
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	host, _ := os.Hostname() // an empty name only leaves it out of the certificate's SAN list
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Logbell", Organization: []string{ownCertOrg}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost", host}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &pk.PublicKey, pk)
	if err != nil {
		return "", "", err
	}
	kb, err := x509.MarshalECPrivateKey(pk)
	if err != nil {
		return "", "", err
	}
	if err := writeAtomic(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", "", err
	}
	if err := writeAtomic(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	if renewed {
		log.Printf("Warning: the self-signed certificate %s %s. It was set aside and a new one was made, with SHA-256 fingerprint %s: give it to the devices that check the certificate when they send logs over TLS",
			cert, why, syslog.CertFingerprint(tls.Certificate{Certificate: [][]byte{der}}))
	}
	return cert, key, nil
}

const noCert = "does not exist"

// certTrouble says why a new certificate is needed, or nothing when the present one is good. A certificate that somebody
// else issued and put there is left alone when it has expired.
func certTrouble(cert, key string, now time.Time) (string, error) {
	cp, err := os.ReadFile(cert)
	if errors.Is(err, os.ErrNotExist) {
		return noCert, nil
	}
	if err != nil {
		return "", err
	}
	kp, err := os.ReadFile(key)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	pair, err := tls.X509KeyPair(cp, kp)
	if err != nil {
		// A certificate that can still be read and was not made here belongs to whoever put it there: say what is
		// wrong and stop, rather than replace it. One that cannot even be read (empty, cut short) is the leavings
		// of a first start that did not finish, and is set aside below.
		if block, _ := pem.Decode(cp); block != nil {
			if leaf, perr := x509.ParseCertificate(block.Bytes); perr == nil && !slices.Equal(leaf.Subject.Organization, []string{ownCertOrg}) {
				return "", errors.New("the certificate in " + cert + " was not made by Logbell and cannot be used with its key (" + err.Error() + "); it is left as it is: repair the pair, or remove both files to go back to a self-signed certificate")
			}
		}
		return "or its key is damaged (" + err.Error() + ")", nil
	}
	leaf := pair.Leaf
	if own := slices.Equal(leaf.Subject.Organization, []string{ownCertOrg}); own && now.After(leaf.NotAfter) {
		return "expired on " + leaf.NotAfter.Format("2006-01-02"), nil
	}
	return "", nil
}

// expiry says when a certificate ends, when that is soon or over.
func expiry(what string, leaf *x509.Certificate, now time.Time) string {
	if leaf == nil || leaf.NotAfter.Sub(now) >= certSoon {
		return ""
	}
	day, own := leaf.NotAfter.Format("2006-01-02"), slices.Equal(leaf.Subject.Organization, []string{ownCertOrg})
	switch over := now.After(leaf.NotAfter); {
	case own && over:
		return what + " expired on " + day + "; restart Logbell to get a new one, and give that to the devices that check it"
	case own:
		return what + " expires on " + day + "; the first start after that makes a new one. For one now, delete tls.crt in the data directory and restart, and give the new one to the devices that check it"
	case over:
		return what + " expired on " + day
	}
	return what + " expires on " + day
}

// certificateCheck reports a certificate that is about to expire: a device that checks it then sends no more logs. One from
// Let's Encrypt is renewed by itself.
func (s *Server) certificateCheck(now time.Time) health.Check {
	var bad []string
	if s.WebTLS != nil {
		if why := expiry("the certificate of the console", s.WebTLS.leaf(), now); why != "" {
			bad = append(bad, why)
		}
	}
	for _, in := range s.Inputs.List() {
		if why := expiry("the certificate for logs over TLS", in.Cert, now); why != "" {
			bad = append(bad, why)
		}
	}
	return health.Check{Name: "certificate", OK: len(bad) == 0, Detail: strings.Join(bad, "; ")}
}
