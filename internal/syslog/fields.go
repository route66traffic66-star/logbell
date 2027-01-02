package syslog

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	// port names: common spellings from Cisco, Huawei, H3C, Ruijie, ZTE, Juniper, Arista, etc.
	reIface = regexp.MustCompile(`(?i)\b(` +
		`(?:App|(?:Four|Two|Eight)?Hundred|Fifty|Forty|Twenty[- ]?Five|Ten|Five|Two)?[- ]?Gig(?:abit)?[- ]?E(?:thernet)?|` +
		`XGigabitEthernet|FastEthernet|Ethernet|Eth-Trunk|Bundle-Ether|Port-channel|Bridge-Aggregation|Route-Aggregation|Vlan-?interface|Vlanif|` +
		`AggregatePort|Tunnel|Loopback|Serial|MEth|` +
		`800GE|400GE|200GE|100GE|50GE|40GE|25GE|10GE|XGE|GE|Te|Gi|Fa|Fo|Hu|Twe|Eth|Et|Po|` +
		`x?gei|ge|xe|et|ae|irb|ethernet|port` +
		`)[-_ ]?(\d+(?:[/:.]\d+)*)\b`)
)

// ifaceNear is how far before its number a port name can begin: the longest is about 30 bytes.
const ifaceNear = 48

// findIface is reIface.FindStringSubmatch without reading the whole text: a port name is one of a few words directly
// before a number, with at most one separator between them. So only the places where such a word stands before a number
// are looked at.
func findIface(s string) []string {
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		at, kind := ifaceWord(s, i)
		if kind == noIface {
			continue
		}
		if kind == wholeIface {
			if number := portNumber(s[i:]); number != "" {
				word := strings.TrimRight(s[at:i], "-_ ")
				return []string{s[at : i+len(number)], word, number}
			}
			continue
		}
		from := max(0, i-ifaceNear)
		for from > 0 && from < i && isASCIIWord(s[from-1]) && isASCIIWord(s[from]) { // not in the middle of a word
			from++
		}
		from = max(0, from-1) // for \b to see what is before
		to := i + 1
		for to < len(s) && (s[to] >= '0' && s[to] <= ':' || s[to] == '/' || s[to] == '.') {
			to++
		}
		if f := reIface.FindStringSubmatch(s[from:min(to+1, len(s))]); f != nil {
			return f
		}
	}
	return nil
}

// portNumber is what (\d+(?:[/:.]\d+)*)\b matches at the start of s: a number that runs into a letter does not count.
func portNumber(s string) string {
	end := 0
	for i := 0; i < len(s); {
		j := i
		for j < len(s) && '0' <= s[j] && s[j] <= '9' {
			j++
		}
		if j == i || (j < len(s) && isASCIIWord(s[j])) {
			break
		}
		end = j
		if j == len(s) || (s[j] != '/' && s[j] != ':' && s[j] != '.') {
			break
		}
		i = j + 1
	}
	return s[:end]
}

type ifaceKind uint8

const (
	noIface    ifaceKind = iota
	partIface            // a port name may end with it, and begin before it: Bridge-Aggregation, Ten Gig E
	wholeIface           // a port name by itself
)

// ifaceWords are the last words of the port names in reIface, in lowercase.
var ifaceWords = func() map[string]ifaceKind {
	words := map[string]ifaceKind{}
	for w := range set("xgigabitethernet", "fastethernet", "vlaninterface", "vlanif", "aggregateport", "tunnel", "loopback", "serial", "meth", "800ge", "400ge", "200ge", "100ge", "50ge", "40ge", "25ge", "10ge",
		"xge", "ge", "te", "gi", "fa", "fo", "hu", "twe", "eth", "et", "po", "xgei", "gei", "xe", "ae", "irb", "port") {
		words[w] = wholeIface
	}
	for w := range set("e", "ether", "ethernet", "trunk", "channel", "aggregation", "interface") {
		words[w] = partIface
	}
	for speed := range set("", "app", "eighthundred", "fourhundred", "twohundred", "hundred", "fifty", "forty", "twentyfive", "five", "ten", "two") {
		for gig := range set("gig", "gigabit") {
			words[speed+gig+"e"], words[speed+gig+"ethernet"] = partIface, partIface
		}
	}
	return words
}()

// ifaceWord tells whether the word before the number at i can be the end of a port name, and where it begins.
func ifaceWord(s string, i int) (at int, kind ifaceKind) {
	end := i
	if c := s[end-1]; c == '-' || c == '_' || c == ' ' {
		end--
	}
	if end < 1 {
		return 0, noIface
	}
	if s[end-1] >= utf8.RuneSelf { // (?i)k also matches the Kelvin sign
		return 0, partIface
	}
	var word [28]byte // longer than any of them
	n := 0
	for ; n < len(word) && n < end && isASCIIWord(s[end-1-n]); n++ {
		c := s[end-1-n]
		if 'A' <= c && c <= 'Z' {
			c |= 0x20
		}
		word[len(word)-1-n] = c
	}
	if n < end && (s[end-1-n] == 0xbf || s[end-1-n] == 0xaa) { // the last bytes of the Kelvin sign and of the long s, which (?i)s matches
		return 0, partIface
	}
	return end - n, ifaceWords[string(word[len(word)-n:])]
}

func (m *Message) addField(k, v string) {
	if m.Fields == nil {
		m.Fields = map[string]string{}
	}
	if _, ok := m.Fields[k]; !ok {
		m.Fields[k] = v
	}
}

// extractFields extracts fields from the body: JSON, key=value, Chinese key:value, port name, up/down state.
func (m *Message) extractFields() {
	msg := m.Message
	switch {
	case strings.HasPrefix(msg, "{") && json.Valid([]byte(msg)):
		var obj map[string]any
		if json.Unmarshal([]byte(msg), &obj) == nil {
			flatten("", obj, m)
			m.Known = true
			if m.Vendor == "" {
				m.Vendor = "json"
			}
			for _, k := range []string{"message", "msg", "short_message", "log"} {
				if v, ok := m.Fields[k]; ok && v != "" {
					m.Message = v
					break
				}
			}
			for _, k := range []string{"host", "hostname", "devname", "device"} {
				if v := m.Fields[k]; v != "" && m.Host == "" {
					m.Host = v
				}
			}
			m.normalizeJSONAccess()
		}
	case m.Vendor == "access" || m.Vendor == "traefik" || m.Vendor == "haproxy":
		// access logs are already parsed positionally; no further key=value extraction (so URL parameters are not taken as fields)
	default:
		var kvs [][]string
		if strings.Contains(msg, "=") {
			kvs = findKV(msg)
		}
		if len(kvs) >= 2 || (len(kvs) == 1 && strings.HasPrefix(msg, kvs[0][1]+"=")) {
			for _, kv := range kvs {
				v := kv[2]
				if len(v) >= 2 && v[0] == '"' {
					v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
				}
				m.addField(kv[1], v)
			}
		}
	}
	if m.Vendor == "fortinet" {
		if v := m.Fields["devname"]; v != "" {
			m.Host = v
		}
		if v := m.fortiText(msg); v != "" {
			m.Message = v
		}
		m.Module, m.Mnemonic = m.Fields["subtype"], m.Fields["logid"]
		if m.Mnemonic == "" {
			m.Mnemonic = m.Fields["log_id"]
		}
	}
	// port name: prefer ifName / interface from key=value
	for _, k := range []string{"ifName", "interface", "intf", "port"} {
		if v := m.Fields[k]; v != "" {
			m.addField("interface", v)
			break
		}
	}
	if f := findIface(m.Message); f != nil && !isTCPPort(m.Message, f) {
		m.addField("interface", strings.ReplaceAll(f[0], " ", ""))
	}
	m.extractAuth()
	defer m.namedPort()
	defer m.fortiPath()
	// state: the last up / down to appear ("changed state to down", "is down")
	st := lastState(m.Message)
	if st == "" && strings.Contains(m.Message, "-line") {
		st = nowLineState(m.Message) // HP / Aruba ProCurve: port 20 is now on-line / off-line
	}
	if st != "" {
		m.addField("state", st)
	}
}

// rePortNamed finds a port by where its name stands: every system has names of its own (ens192, reth0, ether1, 1/1/5,
// mgmt0, a name given by the administrator), and the logs that say a port went up or down are worded alike.
var rePortNamed = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\blink status (?:definitely )?(?:down|up) for interface ([\w.-]+)`),                             // Linux, a port of a bond; the bond is named first
	regexp.MustCompile(`nic_set_carrier: ([\w.-]+): setting kernel carrier|\blibnl: ([\w.-]+), family \d+, ifi \d+, oper `), // Cumulus Linux
	regexp.MustCompile(`(?i)\binterface "?([a-z0-9][\w./:-]*)"?,? (?:changed|has|is|was|went|turned|transitioned|state|link|status)\b|` +
		`\bifName[ =:]+"?([a-z0-9][\w./:-]*)|` + // Juniper
		`^interface,[a-z,]+ ([a-z0-9][\w./:-]*) link (?:down|up)\b|` + // MikroTik
		`(?:^| )\(?(?:slave )?([a-z][\w.-]*\d[\w.-]*)\)?:? (?:NIC )?link (?:is |status (?:definitely )?)?(?:down|up)\b|` + // Linux
		`\bport ([a-z]{1,4}\d+) (?:is|has|changed|link)\b|` + // HP / Aruba ProCurve: port A1
		`^Link: (\d+\.\d+) is (?:down|up)\b`), // F5
}

// notPortNames are words that can stand where rePortNamed looks for a name.
var notPortNames = set("state", "status", "link", "protocol", "the", "is", "has", "was", "name", "port", "index", "type", "and", "or", "that", "which", "physical", "line", "operational", "admin")

// namedPort notes the port of a log about a port that went up or down when its name is not one of reIface.
func (m *Message) namedPort() {
	if m.Fields["state"] == "" || m.Fields["interface"] != "" {
		return
	}
	text := head(m.Message, classifyMax)
	for _, re := range rePortNamed {
		f := re.FindStringSubmatch(text)
		for i := 1; i < len(f); i++ {
			if name := strings.TrimRight(f[i], ".:-"); name != "" && !notPortNames[strings.ToLower(name)] {
				m.addField("interface", name)
				return
			}
		}
	}
}

var reNowLine = regexp.MustCompile(`(?i)\bis now (on|off)-line\b`)

// nowLineState recognizes HP / Aruba ProCurve "is now on-line / off-line".
func nowLineState(s string) string {
	f := reNowLine.FindStringSubmatch(s)
	switch {
	case f == nil:
		return ""
	case strings.EqualFold(f[1], "on"):
		return "up"
	}
	return "down"
}

func flatten(prefix string, v any, m *Message) {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			if prefix != "" {
				k = prefix + "." + k
			}
			flatten(k, vv, m)
		}
	case []any:
		b, _ := json.Marshal(x) // x came from json.Unmarshal, so it always marshals back
		m.addField(prefix, string(b))
	case nil:
		m.addField(prefix, "")
	case float64:
		m.addField(prefix, strconv.FormatFloat(x, 'f', -1, 64))
	default:
		m.addField(prefix, fmt.Sprint(x))
	}
}

var (
	reIP = `((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})`
	// source address: from 1.2.3.4 / [Source: 1.2.3.4] / UserAddress=1.2.3.4 / (IP: 1.2.3.4) / from host '1.2.3.4' / srcip=1.2.3.4
	reAuthIP = regexp.MustCompile(`(?i)(?:\bfrom(?: host)?|source|src_?ip|srcip|user_?address|ip_?addr(?:ess)?|ipaddr|\bip|\baddress|\bhost|rhost|client(?:_?ip)?|remote_?addr(?:ess)?)\s*[:=]?\s*['"\[(]?` + reIP + `\b`)
	// username: for user 'admin' / [user: admin] / UserName=admin / user admin / for invalid user test / for root from
	reAuthUser = regexp.MustCompile(`(?i)(?:for (?:invalid |illegal )?user|\buser(?:_?name)?|\busr|account|login)\s*[:=]?\s*['"\[]?([A-Za-z0-9_.@\\-]{1,64})|password for (?:invalid user )?([A-Za-z0-9_.@-]{1,64}) from`)
)

var reFTPUser = regexp.MustCompile(`\] \[([^\]\s]+)\] (?:OK|FAIL) LOGIN`)

// extractAuth extracts username and source IP (src_ip / user) from login-related logs.
func (m *Message) extractAuth() {
	s := m.Message
	low := strings.ToLower(s)
	if !strings.Contains(low, "login") && !strings.Contains(low, "auth") && !strings.Contains(low, "password") &&
		!strings.Contains(low, "logged") && !strings.Contains(low, "session opened") {
		return
	}
	for _, k := range []string{"srcip", "src_ip", "remip", "rip", "client_ip", "UserAddress", "IPAddress", "Ip", "ip"} {
		if v := m.Fields[k]; v != "" {
			m.addField("src_ip", v)
			break
		}
	}
	for _, k := range []string{"user", "UserName", "User", "username"} {
		if v := m.Fields[k]; v != "" {
			m.Fields["user"] = strings.Trim(v, "<>") // dovecot writes user=<bob>
			break
		}
	}
	if v := reAuthIP.FindStringSubmatch(s); v != nil && strings.ContainsAny(v[1], ".:") && v[1] != ":" {
		m.addField("src_ip", strings.Trim(v[1], "[]()'\""))
	}
	if v := reFTPUser.FindStringSubmatch(s); v != nil && m.Fields["user"] == "" { // vsftpd: [pid 1] [bob] FAIL LOGIN: Client "ip"
		m.addField("user", v[1])
		return
	}
	for _, v := range reAuthUser.FindAllStringSubmatch(s, -1) {
		u := v[1]
		if u == "" {
			u = v[2]
		}
		switch strings.ToLower(u) {
		case "", "failed", "fail", "success", "succeeded", "from", "for", "is", "the", "authentication", "on", "via", "to", "login", "user", "name", "client":
			continue
		}
		m.addField("user", strings.Trim(u, "'\"[]"))
		break
	}
}

// lastState returns the last standalone up/down in the body (case-insensitive), or "" if none.
// Hand scan instead of regex FindAll: it runs on every log, and regex backtracking was a top parse cost.
func lastState(s string) string {
	last := ""
	for i := 0; i < len(s); i++ {
		var w string
		if c := s[i] | 0x20; c != 'u' && c != 'd' {
			continue
		}
		switch {
		case i+2 <= len(s) && strings.EqualFold(s[i:i+2], "up"):
			w = "up"
		case i+4 <= len(s) && strings.EqualFold(s[i:i+4], "down"):
			w = "down"
		default:
			continue
		}
		before := i == 0 || !isWordByte(s[i-1])
		after := i+len(w) == len(s) || !isWordByte(s[i+len(w)])
		if before && after {
			last = w
			i += len(w) - 1
		}
	}
	return last
}

func isWordByte(c byte) bool { return isASCIIWord(c) || c >= 0x80 }

// isASCIIWord is what a regex takes for part of a word.
func isASCIIWord(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

var reTCPPortCtx = regexp.MustCompile(`(?i)(\d|src|dst|source|destination|local|remote|tcp|udp|sport|dport) ?port[- _]?\d+`)

// isTCPPort reports whether "port 22" is a transport-layer port (e.g. from 1.2.3.4 port 22 in an ssh login log), not a switch port.
func isTCPPort(msg string, f []string) bool {
	return strings.EqualFold(f[1], "port") && tcpPortIn(msg)
}

// tcpPortIn is reTCPPortCtx.MatchString, looking only at what stands before the numbers that follow the word port.
func tcpPortIn(s string) bool {
	const near = 24 // "destination port-" and some
	for i := 2; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		j := i
		if c := s[j-1]; c == '-' || c == '_' || c == ' ' {
			j--
		}
		if j >= 2 && strings.EqualFold(s[j-2:j], "rt") && reTCPPortCtx.MatchString(s[max(0, i-near):i+1]) {
			return true
		}
	}
	return false
}
