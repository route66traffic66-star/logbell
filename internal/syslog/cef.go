package syslog

import "strings"

// cefLog is a log in the Common Event Format, which several vendors write:
//
//	CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|UNIFIcategory=System ... msg=Craig accessed UniFi Network using the web.
type cefLog struct {
	vendor, product, version, id, name string
	severity                           int // that of syslog
	extension                          string
}

// cef reads a log in the Common Event Format; what stands before it is left out.
func cef(s string) (log cefLog, ok bool) {
	at := strings.Index(s, "CEF:")
	if at < 0 || at > 128 || at > 0 && s[at-1] != ' ' {
		return log, false
	}
	var part []string
	from, text := 0, s[at:]
	for i := 0; i < len(text) && len(part) < 7; i++ {
		switch text[i] {
		case '\\':
			i++ // \| is a bar in the text
		case '|':
			part = append(part, strings.ReplaceAll(text[from:i], `\|`, "|"))
			from = i + 1
		}
	}
	if len(part) < 7 {
		return log, false
	}
	return cefLog{vendor: part[1], product: part[2], version: part[3], id: part[4], name: part[5], severity: cefSeverity(part[6]), extension: text[from:]}, true
}

// cefSeverity turns the severity of CEF, 0 to 10 with 10 the worst, or a word, into that of syslog.
func cefSeverity(s string) int {
	switch strings.ToLower(s) {
	case "4", "5", "6", "medium":
		return 4
	case "7", "8", "high":
		return 3
	case "9", "10", "very-high":
		return 2
	}
	return 6
}
