package syslog

import (
	"strings"
	"time"
)

// Sophos Firewall writes key=value, in one of two forms. The older one begins with the kind of the device and has the
// model where a name is expected; the newer one has the name:
//
//	device="SFW" date=2018-06-05 time=02:52:56 timezone="BST" device_name="XG330" device_id=C31... log_id=063511617813 log_type="Event" log_component="Interface" ... message="Interface Port2 is Down"
//	device_name="fw1" timestamp="2023-12-14T12:08:29-0500" device_model="XGS107w" device_serial_id="..." log_id="010402403001" log_type="Firewall" log_component="DoS Attack" ...
//
// log_id is two digits each for the type, the component and the subtype, one for the severity, and five for the message.

// sophos recognizes a log of Sophos Firewall, and returns the text of it.
func (m *Message) sophos(rest string) (text string, ok bool) {
	if !strings.Contains(rest, "log_component=") || !strings.Contains(rest, "log_type=") {
		return "", false
	}
	fields := map[string]string{}
	for _, kv := range findKV(rest) {
		if fields[kv[1]] == "" {
			fields[kv[1]] = strings.Trim(kv[2], `"`)
		}
	}
	id := fields["log_id"]
	switch {
	case len(id) == 12 && allDigits(id):
		m.Severity, id = min(int(id[6]-'0'), 7), id[7:]
	case id == "" && len(fields["messageid"]) == 5 && allDigits(fields["messageid"]):
		id = fields["messageid"]
		for _, k := range []string{"severity", "priority"} {
			if lv, ok := levelWords[strings.ToLower(fields[k])]; ok {
				m.Severity = lv
				break
			}
		}
	default:
		return "", false
	}
	m.Vendor, m.Module, m.Mnemonic, m.Known = "sophos", fields["log_component"], id, true
	for k, v := range fields {
		m.addField(k, v)
	}
	if fields["device_model"] != "" && fields["device_name"] != "" {
		m.Host = fields["device_name"]
	}
	for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339} {
		if t, err := time.Parse(layout, fields["timestamp"]); err == nil {
			m.Time = t
		}
	}
	m.sophosObject()
	if fields["message"] != "" {
		return fields["message"], true
	}
	return rest, true
}

// sophosObject notes what a log is about, which is in a field of its own, and how it is now.
func (m *Message) sophosObject() {
	for _, k := range []string{"con_name", "red_id"} { // an IPsec connection, a remote Ethernet device
		if v := m.Fields[k]; v != "" {
			m.addField("vpntunnel", v)
		}
	}
	if name := m.Fields["connectionname"]; name != "" && strings.EqualFold(m.Fields["Mode"], "Site to Site") { // SSL VPN
		m.addField("vpntunnel", name)
	}
	switch m.Mnemonic { // the gateway of a line to the internet
	case "17814":
		m.addField("interface", m.Fields["gatewayname"])
	case "19021":
		m.addField("interface", m.Fields["gw_name"])
		m.addField("state", "up")
	case "19022":
		m.addField("interface", m.Fields["gw_name"])
		m.addField("state", "down")
	}
}

func allDigits(s string) bool {
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// sophosEvents is which event the number of a log stands for.
var sophosEvents = map[string]string{
	// high availability: this appliance has a fault, or takes over, or is alone
	"60012": "ha_switch", "60013": "ha_switch", "60015": "ha_switch", "60016": "ha_switch", "60017": "ha_switch", "17838": "ha_switch",
	"60014": "none", "60018": "none", "60019": "none", // it takes its place, as the spare or at its start
	"60023": "port_down", "60024": "port_down", // a monitored port, with the state of the pair
	// IPsec: terminated, and the reasons why one is not set up
	"17802": "vpn_down", "18046": "vpn_down", "18047": "vpn_down", "18048": "vpn_down", "18049": "vpn_down", "18051": "vpn_down", "18052": "vpn_down",
	"18055": "vpn_down", "18057": "vpn_down", "18058": "vpn_down", "18059": "vpn_down", "18060": "vpn_down", "18062": "vpn_down", "18063": "vpn_down",
	"18069": "vpn_down", "18070": "vpn_down", "18072": "vpn_down",
	"18044": "none", "18045": "none",
	"18015": "vpn_down", // a remote Ethernet device
	// logins: to the firewall, to its user portals, and of an administrator
	"17702": "login_fail", "17705": "login_fail", "17708": "login_fail", "17719": "login_fail", "17711": "sslvpn_auth_fail",
	// intrusion prevention, traffic to command and control servers, viruses
	"06001": "ids_attack", "06002": "ids_attack", "07001": "ids_attack", "07002": "ids_attack", "18009": "ids_attack", "18010": "ids_attack",
	"08001": "ids_attack", "09001": "ids_attack", "10001": "ids_attack", "11001": "ids_attack", "12001": "ids_attack",
	"03001": "ddos_flood", "13012": "ddos_flood",
	"19024": "none", // a line that is slower than asked for, and works
	"18031": "none", // the use of memory, processor and disk, sent all the time
}

// sophosOver are the logs that say a trouble is over.
var sophosOver = set("17801", "18014", "19023")

// sophosEvent tells which event a log of Sophos Firewall stands for, and whether it says that a trouble is over.
func (m *Message) sophosEvent() (event string, over bool) {
	if e := sophosEvents[m.Mnemonic]; e != "" || sophosOver[m.Mnemonic] {
		return e, sophosOver[m.Mnemonic]
	}
	switch m.Mnemonic {
	case "17813", "17814", "17820", "19021", "19022": // a port, a gateway, the link to the other firewall of a pair
		switch m.Fields["state"] {
		case "down":
			return "port_down", false
		case "up":
			return "port_up", false
		}
	case "17824", "17825": // SSL VPN connected, disconnected: a user who comes and goes is no tunnel
		switch {
		case m.Fields["vpntunnel"] == "":
			return "none", false
		case m.Mnemonic == "17824":
			return "", true
		}
		return "vpn_down", false
	case "17502", "17504":
		if m.Fields["log_component"] == "GUI" {
			return "config_change", false
		}
	case "17071": // the web application firewall logs every request, and why it stopped one
		if r := m.Fields["reason"]; r == "waf" || r == "av" {
			return "ids_attack", false
		}
		return "none", false
	}
	switch m.Fields["log_type"] { // what went through and what a policy stopped
	case "Firewall", "Content Filtering", "Anti-Spam", "SSL":
		return "none", false
	}
	return "", false
}
