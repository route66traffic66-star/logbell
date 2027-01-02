package syslog

import (
	"net"
	"regexp"
	"strings"
	"time"
)

// Brocade Fabric OS writes one log in three forms, and so do SLX-OS and Network OS, which come from it:
//
//	2019/10/25-17:51:05, [C3-1001], 937, CHASSIS, ERROR, switch, Port 18 failed due to SFP validation failure.
//	0 AUDIT, 2019/10/14-06:07:33 (UTC), [SULB-1003], INFO, FIRMWARE, admin/admin/192.0.2.2/telnet/CLI, ad_0/switch, , Firmwarecommit has started.
//	[log@1588 value="RASLOG"][msgid@1588 value="SEC-3022"][severity@1588 value="INFO"][swname@1588 value="sw1"] Event: logout, ...
//
// The last one is the structured data of RFC 5424, which the switch also sends behind an RFC 3164 header.
var (
	reBrocade      = regexp.MustCompile(`(?s)^(?:\d+ )?(AUDIT, ?)?(\d{4}/\d\d/\d\d-\d\d:\d\d:\d\d)(?:\.\d+)?(?: \([A-Z]+\))?, ?\[([A-Z][A-Z0-9_]*-\d{3,5})\], ?(.*)$`)
	reBrocadeLog   = regexp.MustCompile(`(?s)^(?:\d+, ?)?(?:[^,]*, ?)?? *(CRITICAL|ERROR|WARNING|INFO), ?([^,]*), ?(.*)$`)
	reBrocadeAudit = regexp.MustCompile(`(?s)^ *(CRITICAL|ERROR|WARNING|INFO), ?[^,]*, ?([^,]*), ?([^,]*), ?([^,]*), ?(.*)$`)
	reBrocadeSD    = regexp.MustCompile(`(?s)^((?:\[[A-Za-z0-9]+(?:@1588)? (?:[^\]\\]|\\.)*\])+) ?(.*)$`)
	reBrocadeItem  = regexp.MustCompile(`\[(\w+)@1588 value="((?:[^"\\]|\\.)*)"`)
	reBrocadeID    = regexp.MustCompile(`^[A-Z][A-Z0-9_]*-\d{3,5}$`)
)

// raslog reads a log of Brocade in any of its forms, and returns the text of it.
func (m *Message) raslog(rest string) (text string, ok bool) {
	if sd := m.Fields["sd"]; strings.Contains(sd, "@1588 ") {
		return m.raslogItems(sd, rest)
	}
	if strings.HasPrefix(rest, "[") && strings.Contains(rest, "@1588 ") {
		if v := reBrocadeSD.FindStringSubmatch(rest); v != nil {
			return m.raslogItems(v[1], v[2])
		}
		return "", false
	}
	v := submatchIf(strings.Contains(rest, "], ") && strings.Contains(rest, "/"), reBrocade, rest)
	if v == nil {
		return "", false
	}
	m.raslogID(v[3])
	if m.Time.Equal(m.Received) { // no header said when
		if t, err := time.ParseInLocation("2006/01/02-15:04:05", v[2], time.Local); err == nil {
			m.Time = t
		}
	}
	if v[1] == "" {
		if f := reBrocadeLog.FindStringSubmatch(v[4]); f != nil {
			m.raslogFrom(f[1], f[2])
			return f[3], true
		}
		return v[4], true
	}
	f := reBrocadeAudit.FindStringSubmatch(v[4])
	if f == nil {
		return v[4], true
	}
	name := f[3] // the field beside it is empty, and which of the two comes first depends on the release
	if strings.TrimSpace(name) == "" {
		name = f[4]
	}
	m.raslogFrom(f[1], switchName(name))
	if who := strings.Split(f[2], "/"); len(who) >= 3 { // user/role/address/interface/application
		if who[0] != "" && !strings.EqualFold(who[0], "none") {
			m.addField("user", who[0])
		}
		if net.ParseIP(who[2]) != nil {
			m.addField("src_ip", who[2])
		}
	}
	return f[5], true
}

func (m *Message) raslogItems(sd, text string) (string, bool) {
	item := map[string]string{}
	for _, v := range reBrocadeItem.FindAllStringSubmatch(sd, -1) {
		item[v[1]] = v[2]
	}
	id := item["msgid"]
	if id == "" {
		id = m.Mnemonic
	}
	if !reBrocadeID.MatchString(id) {
		return "", false
	}
	m.raslogID(id)
	m.raslogFrom(item["severity"], item["swname"])
	return strings.TrimPrefix(strings.TrimPrefix(text, "\ufeff"), "BOM"), true
}

// raslogID takes the message ID of the manual, such as EM-1034, for the event name, and the part of it before the number for the module.
func (m *Message) raslogID(id string) {
	module, _, _ := strings.Cut(id, "-")
	m.Vendor, m.Module, m.Mnemonic, m.Known = "brocade", module, id, true
}

func (m *Message) raslogFrom(severity, name string) {
	if lv, ok := levelWords[strings.ToLower(severity)]; ok {
		m.Severity = lv
	}
	if m.Host == "" {
		m.Host = strings.TrimSpace(name)
	}
}

// switchName is the name of the switch in "ad_0/sw1/FID 128" of an audit log.
func switchName(s string) string {
	for _, part := range strings.Split(s, "/") {
		part = strings.TrimSpace(part)
		if part != "" && !strings.EqualFold(part, "none") && !strings.HasPrefix(part, "ad_") && !strings.HasPrefix(part, "FID ") {
			return part
		}
	}
	return ""
}

// reJunosPair finds the values in the structured data of Junos: interface-name="xe-0/0/1".
var reJunosPair = regexp.MustCompile(`([A-Za-z][\w.-]*)="((?:[^"\\]|\\.)*)"`)

// junosSD reads a log that Junos sends with "structured-data", which names the event in the header. With "brief" it has no
// text at all, and the values are all there is to read.
func (m *Message) junosSD(sd, text string) string {
	m.Vendor, m.Known = "juniper", true
	if strings.TrimSpace(text) != "" {
		return text
	}
	var out []string
	for _, v := range reJunosPair.FindAllStringSubmatch(sd, -1) {
		switch v[1] {
		case "interface-name":
			m.addField("interface", v[2])
		case "operational-status":
			if state := lastState(v[2]); state != "" {
				m.addField("state", state)
			}
		}
		out = append(out, v[0])
	}
	return strings.Join(out, " ")
}
