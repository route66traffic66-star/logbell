package syslog

import (
	"regexp"
	"strings"
	"time"
)

// SonicWall writes key=value, where m is the number of the event and pri its severity, or CEF with the same number:
//
//	id=firewall sn=18B16989BF80 time="2019-02-26 06:49:44" fw=10.8.139.192 pri=1 c=32 m=82 msg="Possible port scan detected" n=1 src=69.147.88.7:443:X1 ...
//	FEB 26 2019 06:53:50 18B16989BF80 CEF:0|SonicWall|NSa 3650|6.5.4.1-25n|608|IPS Detection Alert|9|cat=32 ... msg="IPS Detection Alert: ..."
//
// "%s" in the texts of its event list is a name, such as that of a port.
var (
	reSonicWall     = regexp.MustCompile(`^\s*id=.*\bsn=[0-9A-Fa-f]{12}\b.*\bpri=[0-7]\b.*\bm=\d{1,4}\b`)
	reSonicWallPath = regexp.MustCompile(`(?i)^Interface (\S+) (?:Link Is )?(up|down)\b|^Probing (failure|succeeded) on (\S+)|^Network Monitor: (?:Host (.+) is (offline|online)|Policy (.+) status is (up|down))\b`)
)

// sonicWall recognizes a log of a SonicWall firewall, and returns the text of it.
func (m *Message) sonicWall(rest string) (text string, ok bool) {
	log, inCEF := cef(rest)
	inCEF = inCEF && strings.EqualFold(log.vendor, "SonicWall")
	if !inCEF && (!strings.Contains(rest, " fw=") || !reSonicWall.MatchString(rest)) {
		return "", false
	}
	number, list := log.id, log.extension
	if !inCEF {
		list = rest
	}
	fields := map[string]string{}
	for _, kv := range findKV(list) {
		if _, twice := fields[kv[1]]; !twice {
			fields[kv[1]] = strings.Trim(kv[2], `"`)
		}
	}
	if !inCEF {
		pri := fields["pri"]
		if number = fields["m"]; !allDigits(number) || len(pri) != 1 || pri[0] < '0' || pri[0] > '7' { // they stood in a text
			return "", false
		}
		m.Severity = int(pri[0] - '0')
	} else {
		text, m.Severity = log.name, log.severity
		m.addField("model", log.product)
	}
	for k, v := range fields {
		m.addField(k, v)
	}
	if !inCEF {
		switch id := m.Fields["id"]; { // the name of the device, once the administrator has given one
		case id != "firewall" && id != "":
			m.Host = id
		case m.Host == "":
			m.Host = m.Fields["fw"]
		}
		if m.Time.Equal(m.Received) { // no header
			if t, err := time.ParseInLocation("2006-01-02 15:04:05", m.Fields["time"], time.Local); err == nil {
				m.Time = t
			} else if t, err := time.Parse("2006-01-02 15:04:05 MST", m.Fields["time"]); err == nil {
				m.Time = t
			}
		}
	}
	m.Vendor, m.Module, m.Mnemonic, m.Known = "sonicwall", "SonicOS", number, true
	if v := m.Fields["msg"]; v != "" {
		text = v
	}
	if address, _, _ := strings.Cut(m.Fields["src"], ":"); address != "" { // 69.147.88.7:443:X1
		m.addField("src_ip", address)
	}
	if v := m.Fields["usr"]; v != "" {
		m.addField("user", v)
	}
	if v := reSonicWallPath.FindStringSubmatch(text); v != nil {
		m.addField("interface", v[1]+v[4]+v[5]+v[7])
		switch strings.ToLower(v[2] + v[3] + v[6] + v[8]) {
		case "up", "succeeded", "online":
			m.addField("state", "up")
		default:
			m.addField("state", "down")
		}
	}
	return text, true
}

// sonicWallEvents is which event the number of a log stands for. The numbers are in the log event reference of SonicOS.
var sonicWallEvents = map[string]string{
	"566": "port_down", "1434": "port_up", "1435": "port_down",
	"326": "port_down", "706": "port_down", "1101": "port_down", // the check of a line, a host or a path
	"567": "none", "568": "none", // an address that changes on a port
	"1205": "none", "1206": "none", "1207": "none", // a port of the other firewall of a pair
	// high availability, and the change to another line
	"144": "ha_switch", "145": "ha_switch", "148": "ha_switch", "149": "ha_switch", "150": "ha_switch", "151": "ha_switch", "153": "ha_switch", "170": "ha_switch",
	"584": "ha_switch",
	"146": "none", "147": "none", // the other one has become active, and says so
	"158": "none", "671": "none", "672": "none",
	// hardware
	"575": "hw_fault", "1442": "hw_fault", "576": "fan_fail", "577": "temp_high", "578": "temp_high", "579": "temp_high", "1043": "power_fail",
	"1524": "poe_fault", "61": "mem_high",
	// restarts; the texts of the first say no more than "Diagnostic Code A"
	"93": "reboot", "94": "reboot", "95": "reboot", "164": "reboot", "599": "reboot", "600": "reboot", "601": "reboot",
	"521": "reboot", "668": "reboot", "1047": "reboot", "1058": "reboot", "1059": "reboot", "1392": "reboot", "1393": "reboot", "1444": "reboot", "1495": "reboot", "1496": "reboot",
	"1426": "none", // an access point
	"53":   "fw_session_full", "1196": "table_full",
	"847": "arp_conflict", "1422": "arp_conflict", "1040": "arp_conflict",
	// logins
	"30": "login_fail", "32": "login_fail", "33": "login_fail", "35": "login_fail", "200": "login_fail", "329": "login_fail",
	"1552": "login_fail", "1570": "login_fail", "1572": "login_fail", "1655": "login_fail", "1672": "login_fail",
	"29": "login_ok", "199": "login_ok", "235": "login_ok", "236": "login_ok",
	// attacks, scans, viruses and botnets
	"22": "ids_attack", "23": "ids_attack", "27": "ids_attack", "82": "ids_attack", "83": "ids_attack", "177": "ids_attack", "178": "ids_attack", "179": "ids_attack",
	"267": "ids_attack", "446": "ids_attack", "580": "ids_attack", "606": "ids_attack", "608": "ids_attack", "609": "ids_attack", "789": "ids_attack", "790": "ids_attack",
	"794": "ids_attack", "795": "ids_attack", "809": "ids_attack", "1098": "ids_attack", "1099": "ids_attack", "1200": "ids_attack", "1201": "ids_attack",
	"1316": "ids_attack", "1376": "ids_attack", "1387": "ids_attack", "1471": "ids_attack", "1476": "ids_attack", "1477": "ids_attack",
	"1518": "ids_attack", "1519": "ids_attack", "1593": "ids_attack",
	"1154": "none", "1155": "none", "1198": "none", "1199": "none", "1474": "none", "1475": "none", // what a policy on applications or countries blocked
	// floods
	"25": "ddos_flood", "81": "ddos_flood", "859": "ddos_flood", "860": "ddos_flood", "864": "ddos_flood", "866": "ddos_flood", "898": "ddos_flood", "901": "ddos_flood",
	"904": "ddos_flood", "905": "ddos_flood", "908": "ddos_flood", "909": "ddos_flood", "1180": "ddos_flood", "1181": "ddos_flood", "1213": "ddos_flood", "1214": "ddos_flood",
	"1363": "ddos_flood", "1366": "ddos_flood", "1369": "ddos_flood", "1371": "ddos_flood", "1443": "ddos_flood", "1450": "ddos_flood", "1451": "ddos_flood", "1452": "ddos_flood",
	"856": "none", "857": "none", "858": "none", "862": "none", "863": "none", // an administrator changed the protection
	// IPsec
	"401": "vpn_down", "402": "vpn_down", "403": "vpn_down", "404": "vpn_down", "409": "vpn_down", "410": "vpn_down", "968": "vpn_down", "971": "vpn_down", "981": "vpn_down",
	"67": "none", "412": "none", "413": "none", // a packet that fails the check; keys that are replaced
	"1382": "config_change",
}

// sonicWallOver are the logs that say a trouble is over. SonicWall sends most of them with the severity alert.
var sonicWallOver = map[string]string{
	"565": "port_up", "436": "port_up", "707": "port_up", "1100": "port_up",
	"435": "", "585": "", // the first line is in use again, a line works again
	"157": "", "674": "", "1208": "", // the pair is in step, its checks succeed
	"861": "", "867": "", "906": "", "907": "", "1182": "", "1370": "", // floods
	"89": "", "978": "", // IPsec
	"1076": "", "1151": "", "1170": "", // agents for single sign-on and terminal servers, WAN acceleration
}

// sonicWallEvent tells which event the number of a log stands for, and whether it says that a trouble is over.
func (m *Message) sonicWallEvent() (event string, over bool) {
	if e, ok := sonicWallOver[m.Mnemonic]; ok {
		return e, true
	}
	return sonicWallEvents[m.Mnemonic], false
}
