package secret

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"unicode/utf8"
)

// Locked is data that opens with a password, on any machine.
type Locked struct {
	Iterations int    `json:"iterations,omitempty"` // of PBKDF2 with HMAC-SHA-256
	Salt       []byte `json:"salt,omitempty"`
	Nonce      []byte `json:"nonce,omitempty"`
	Sealed     []byte `json:"sealed,omitempty"` // AES-256-GCM
}

const (
	// MinPassword is the shortest password that locks something: whoever has the file can try as often as they like.
	MinPassword = 12
	iterations  = 600_000
	// maxIterations keeps a made-up file from occupying the machine for hours.
	maxIterations = 10_000_000
)

// What Lock and Unlock can refuse.
var (
	ErrShortPassword = errors.New("the password needs at least 12 characters")
	ErrLocked        = errors.New("the password is wrong, or the file was changed")
)

// lockedFor is bound to the data: nothing else that is ever locked with a password can be passed off as a backup.
var lockedFor = []byte("logbell backup")

// Lock encrypts data with a password.
func Lock(password string, data []byte) (Locked, error) {
	if utf8.RuneCountInString(password) < MinPassword {
		return Locked{}, ErrShortPassword
	}
	l := Locked{Iterations: iterations, Salt: make([]byte, 16)}
	rand.Read(l.Salt)
	b, err := l.box(password)
	if err != nil {
		return Locked{}, err
	}
	l.Nonce = make([]byte, b.aead.NonceSize())
	rand.Read(l.Nonce)
	l.Sealed = b.aead.Seal(nil, l.Nonce, data, lockedFor)
	return l, nil
}

// Unlock returns what was locked. Nothing of it is returned when a single byte is different.
func (l Locked) Unlock(password string) ([]byte, error) {
	if l.Iterations < 1 || l.Iterations > maxIterations {
		return nil, ErrLocked
	}
	b, err := l.box(password)
	if err != nil {
		return nil, err
	}
	if len(l.Nonce) != b.aead.NonceSize() {
		return nil, ErrLocked
	}
	data, err := b.aead.Open(nil, l.Nonce, l.Sealed, lockedFor)
	if err != nil {
		return nil, ErrLocked
	}
	return data, nil
}

func (l Locked) box(password string) (*Box, error) {
	key, err := pbkdf2.Key(sha256.New, password, l.Salt, l.Iterations, 32)
	if err != nil {
		return nil, err
	}
	return New(key)
}
