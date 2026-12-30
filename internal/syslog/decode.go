package syslog

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// Decode converts raw bytes to a UTF-8 string: valid UTF-8 is returned as-is; otherwise it decodes as GB18030 (compatible with GBK and GB2312),
// an encoding common in Chinese logs from domestic devices. UTF-8 that was cut in the middle of a character, by a length limit
// on the way, stays UTF-8. Undecodable bytes become the replacement character; the whole log is never dropped.
func Decode(b []byte) string {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	if utf8.Valid(b) {
		return string(b)
	}
	if cutUTF8(b) {
		return string(bytes.ToValidUTF8(b, []byte("�")))
	}
	if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && utf8.Valid(out) {
		return string(out)
	}
	return string(bytes.ToValidUTF8(b, []byte("�")))
}

// cutUTF8 tells whether text that is not valid UTF-8 was meant to be: nearly all of it is, or only its last character
// is incomplete. In GB18030 text few bytes happen to form UTF-8 characters.
func cutUTF8(b []byte) bool {
	good, bad := 0, 0
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		switch {
		case r == utf8.RuneError && n == 1:
			if !utf8.FullRune(b) { // the text ends within a character
				return bad == 0 || good > 2*bad
			}
			bad++
		case n > 1:
			good++
		}
		b = b[n:]
	}
	return good > 2*bad
}
