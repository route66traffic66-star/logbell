package audit

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// The hash chain shows a record that was altered, or taken out of the middle. It cannot show that the newest
// records were cut off: what is left is a whole chain. So the number and hash of the newest record are also
// kept in a file of their own, audit.jsonl.head, which is written after the record itself is on the disk. The log
// may therefore be ahead of it by what was written just before a power failure, but never behind.

// head is the newest record that is known to be on the disk.
type head struct {
	seq  int64
	hash string
}

// headFormat has a fixed length, so that writing it in place never leaves a part of the previous one.
const headFormat = "%020d %-64s\n"

// readHead parses the marker strictly: exactly the fixed-length form
// writeHead writes. Anything else -- a shortened number, a hash that is
// not hex, extra text after it -- is not a marker this program wrote,
// and must not be read as one that happens to fit the log that is left.
func readHead(path string) (head, bool) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) != 86 || b[20] != ' ' || b[85] != '\n' {
		return head{}, false
	}
	var h head
	for _, c := range b[:20] {
		if c < '0' || c > '9' {
			return head{}, false
		}
		h.seq = h.seq*10 + int64(c-'0')
	}
	for _, c := range b[21:85] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return head{}, false
		}
	}
	h.hash = string(b[21:85])
	if h.seq < 1 {
		return head{}, false
	}
	return h, true
}

// startAction is what the program records at every start, with its version.
const startAction = "service started"

// beforeMarker tells whether a version, such as v3.10.0, is older than the marker, which came with 3.11.
func beforeMarker(version string) bool {
	var major, minor int
	n, _ := fmt.Sscanf(strings.TrimPrefix(version, "v"), "%d.%d", &major, &minor) // the number of fields says it all
	return n == 2 && (major < 3 || major == 3 && minor < 11)
}

func writeHead(path string, h head) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(fmt.Appendf(nil, headFormat, h.seq, h.hash), 0)
	return errors.Join(err, f.Sync(), f.Close())
}

// missing says what is wrong when the log ends before the record that is known to have been written. at is the
// hash the log has under that record's number.
func (h head) missing(count int64, at string) string {
	switch {
	case h.seq > count:
		return fmt.Sprintf("the newest %d records are missing: the log ends at record %d, but %d were written", h.seq-count, count, h.seq)
	case h.hash != "" && at != h.hash:
		return fmt.Sprintf("record %d is not the one that was written; the end of the log may have been replaced", h.seq)
	}
	return ""
}

// markHead notes the newest record that is on the disk. The caller holds l.mu.
func (l *Log) markHead(h head) {
	if h == l.head {
		return
	}
	// The in-memory marker advances even when the file cannot be
	// written: Verify compares against it, and a marker that stayed
	// behind would let the newest records be cut off unnoticed for as
	// long as the file stays unwritable.
	l.head = h
	l.headErr = writeHead(l.path+headSuffix, h)
}
