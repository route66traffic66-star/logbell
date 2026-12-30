package syslog

import (
	"bufio"
	"io"
	"strconv"
)

const maxFrame = 256 * 1024

// FrameReader reads logs one by one from a TCP stream, auto-detecting both framing methods (RFC 6587):
//   - length prefix (octet-counting): "123 <34>1 2026-...", no newline required after the length;
//   - delimiter (non-transparent framing): ends with \n, \r\n or \0.
//
// Each frame is judged separately, so mixing both on one connection works. Of a log over the size limit the beginning is
// kept and the rest skipped: the logs behind it on the same connection must not be lost with it.
type FrameReader struct {
	r   *bufio.Reader
	Cut int // how many logs were over the limit
}

func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{r: bufio.NewReaderSize(r, 64*1024)}
}

// Next returns the next log (raw bytes, without the delimiter). At end of stream it returns io.EOF.
func (f *FrameReader) Next() ([]byte, error) {
	for {
		b, err := f.r.Peek(1)
		if err != nil {
			return nil, err
		}
		switch c := b[0]; {
		case c == '\n' || c == '\r' || c == 0: // skip surplus delimiters
			_, _ = f.r.ReadByte() // the byte was just peeked, so this cannot fail
			continue
		case c >= '1' && c <= '9':
			if msg, ok, err := f.octet(); ok || err != nil {
				return msg, err
			}
		}
		return f.delimited()
	}
}

// octet tries to read by length prefix; an invalid prefix returns ok=false and consumes nothing.
func (f *FrameReader) octet() ([]byte, bool, error) {
	head, _ := f.r.Peek(8) // at most 7 digits + a space
	n := 0
	for n < len(head) && head[n] >= '0' && head[n] <= '9' {
		n++
	}
	if n == 0 || n >= len(head) || head[n] != ' ' {
		return nil, false, nil
	}
	size, _ := strconv.Atoi(string(head[:n])) // at most 7 digits
	// "<PRI>" must follow the length immediately, otherwise it may be a plain log starting with a digit
	if next, _ := f.r.Peek(n + 2); len(next) < n+2 || next[n+1] != '<' { // a short Peek shows up as len(next) < n+2
		return nil, false, nil
	}
	_, _ = f.r.Discard(n + 1) // those bytes were just peeked, so this cannot fail
	buf := make([]byte, min(size, maxFrame))
	got, err := io.ReadFull(f.r, buf)
	if err != nil {
		if got > 0 {
			// The sender hung up or was cut off inside the frame (a TLS
			// close without the last record, a reset): keep what
			// arrived, as the delimited framing does, instead of
			// dropping the log whole. The next call returns the error.
			return trimEnd(buf[:got]), true, nil
		}
		return nil, true, err
	}
	if size > maxFrame {
		f.Cut++
		_, _ = f.r.Discard(size - maxFrame) // when the stream ends here, the next call says so
	}
	return trimEnd(buf), true, nil
}

func (f *FrameReader) delimited() ([]byte, error) {
	var out []byte
	cut := false
	for {
		b, err := f.r.ReadByte()
		if err != nil {
			if len(out) > 0 { // the sender hung up or was cut off after its last log; the next call returns the error
				return trimEnd(out), nil
			}
			return nil, err
		}
		if b == '\n' || b == 0 {
			return trimEnd(out), nil
		}
		if len(out) < maxFrame {
			out = append(out, b)
		} else if !cut {
			cut = true
			f.Cut++
		}
	}
}

func trimEnd(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == 0) {
		b = b[:len(b)-1]
	}
	return b
}
