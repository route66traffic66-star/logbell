package syslog

import (
	"regexp"
	"strings"
)

// A log of FortiOS says what it is about by its number: the last six digits of logid are the message, the two before them
// the subtype, and the first two the type. The text is often no help. "PSU [2] not detected" is how a power supply is
// reported, "AP hq-1 left." is an access point gone. So for the event logs, type 01, the message number decides.
//
// "none" is a log whose text reads like a fault and that reports none.
//
// The numbers and their names are in the FortiOS Log Message Reference. Logs whose direction is in another field are not
// here: an interface or a tunnel that changed can be up or down (see fortiState, and the event vpn_down).
var fortiEvents = map[string]string{
	// power, fans, temperature, hardware
	"022105": "power_fail", "022114": "power_fail", "022116": "power_fail", "022117": "power_fail",
	"022108": "fan_fail", "022109": "temp_high",
	"022102": "hw_fault", "022107": "hw_fault", "022110": "hw_fault", "022111": "hw_fault", "020209": "hw_fault",
	// memory: conserve mode of the kernel, of the scanners, and of the SSL VPN daemon
	"022011": "mem_high", "022022": "mem_high", "022802": "mem_high", "022810": "mem_high", "039952": "mem_high",
	// restarts
	"032009": "reboot", "032138": "reboot", "032200": "reboot", "032545": "reboot",
	// logins of administrators and of users
	"032002": "login_fail", "032021": "login_fail", "043009": "login_fail", "043010": "login_fail", "029003": "login_fail",
	"043013": "login_fail", "043017": "login_fail", "043026": "login_fail",
	"039426": "sslvpn_auth_fail",
	// high availability
	"035011": "ha_switch", "035013": "ha_switch", "035016": "ha_switch", "037892": "ha_switch", "037893": "ha_switch", "037898": "ha_switch",
	"037901": "ha_switch", "037908": "ha_switch", "037909": "ha_switch", "027001": "ha_switch",
	"043803": "ha_switch", "043804": "ha_switch", "043809": "ha_switch",
	// IPsec; from 37184 on the same again for IKEv2
	"037121": "vpn_down", "037123": "vpn_down", "037124": "vpn_down", "037125": "vpn_down", "037126": "vpn_down",
	"037128": "vpn_down", "037130": "vpn_down", "037136": "vpn_down", "037137": "vpn_down", "023102": "vpn_down",
	"037185": "vpn_down", "037187": "vpn_down", "037188": "vpn_down", "037189": "vpn_down", "037190": "vpn_down",
	"037192": "vpn_down", "037194": "vpn_down", "037200": "vpn_down", "037201": "vpn_down",
	// address translation out of ports or addresses
	"020007": "fw_session_full", "022013": "fw_session_full", "022014": "fw_session_full",
	// servers behind a virtual server
	"046001": "a10_slb_down", "046003": "a10_slb_down", "046005": "a10_slb_down",
	// attacks that the wireless intrusion detection sees
	"043530": "ids_attack", "043531": "ids_attack", "043532": "ids_attack", "043533": "ids_attack", "043534": "ids_attack",
	"043535": "ids_attack", "043542": "ids_attack", "043544": "ids_attack", "043546": "ids_attack", "043548": "ids_attack",
	"046006": "none", // one failed check, which takes no server out yet
	"022970": "loop", // a MAC address that moves between ports
	// the configuration replaced: changed from outside, restored from a file, or back to the factory one
	"032203": "config_change", "032252": "config_change", "032400": "config_change",
}

// fortiOver are the logs that say a trouble is over, whatever severity they have. FortiOS calls it critical that the
// power is back or that a member has joined the cluster.
var fortiOver = set(
	"022104", "022115", "022150", "022151", "022153", // power, voltage, fans, temperature
	"022012", "022023", "022801", "022803", "039953", // out of conserve mode
	"022701",                     // the IPS inspects again
	"037894", "037902", "037907", // cluster member joined, heartbeat back
	"046000", "046002", // server behind a virtual server
	"020118", "022901", "022915", "032105", "032106", // rating service, FortiAnalyzer, FortiGuard, time server
	"023101", "043551") // IPsec tunnel, access point

// fortiState are the logs about a path that came or went, with the direction in the field status: "down" or "die", "up" or "alive".
var fortiState = set("020090", "020099", "022921", "022922", "022932")

// fortiNumber returns the message number of a FortiOS event log, and nothing for any other log.
func (m *Message) fortiNumber() string {
	if m.Vendor != "fortinet" || m.Fields["logid"] == "" || len(m.Mnemonic) != 10 || m.Mnemonic[:2] != "01" {
		return ""
	}
	return m.Mnemonic[4:]
}

// fortiEvent tells which event the number of a log stands for, and whether the log says that a trouble is over.
func (m *Message) fortiEvent() (event string, over bool) {
	if id := m.fortiNumber(); id != "" {
		return fortiEvents[id], fortiOver[id]
	}
	if m.Vendor != "fortinet" || len(m.Mnemonic) < 8 {
		return "", false
	}
	if m.Fields["logid"] == "" {
		return m.fortiOwnEvent()
	}
	if len(m.Mnemonic) != 10 {
		return "", false
	}
	switch id := m.Mnemonic[4:]; m.Mnemonic[:2] { // the security profiles, a type each
	case "02": // antivirus: infected, and traffic to a botnet
		if id >= "008192" && id <= "008199" || id == "009248" || id == "009249" {
			event = "ids_attack"
		}
	case "04": // IPS signatures
		event = "ids_attack"
	case "07": // DoS policy, which also finds scans
		event = "ddos_flood"
		if attack := m.Fields["attack"]; strings.Contains(attack, "scan") || strings.Contains(attack, "sweep") {
			event = "ids_attack"
		}
	case "12": // web application firewall: signatures, then what its other lists and limits blocked
		switch id {
		case "030248", "030249", "030251", "030252", "030253", "030255", "030257", "030261":
			event = "ids_attack"
		}
	case "15": // a name or an address of a botnet asked for in DNS
		if id == "054600" || id == "054601" {
			event = "ids_attack"
		}
	}
	return event, false
}

// fortiOS recognizes a log of FortiOS: key=value with a logid of ten digits. Before any other vendor, because its text can
// quote one: msg="BGP: %BGP-5-ADJCHANGE: VRF 0 neighbor 192.0.2.1 Down BGP Notification FSM-ERR".
func fortiOS(rest string) bool {
	i := strings.Index(rest, "logid=")
	if i < 0 || i > 0 && rest[i-1] != ' ' && rest[i-1] != ',' {
		return false
	}
	id := strings.TrimPrefix(rest[i+len("logid="):], `"`)
	if len(id) < 10 {
		return false
	}
	for _, c := range []byte(id[:10]) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return strings.Contains(rest, "devname=") || strings.Contains(rest, "type=")
}

// fortiPath sets the state and the interface of a log about a path, which has them in fields of its own.
func (m *Message) fortiPath() {
	if name := m.Fields["devintfname"]; name != "" && m.Fields["interface"] == "" {
		m.addField("interface", name)
	}
	if !fortiState[m.fortiNumber()] {
		return
	}
	switch strings.ToLower(m.Fields["status"]) {
	case "down", "die", "dead":
		m.Fields["state"] = "down"
	case "up", "alive":
		m.Fields["state"] = "up"
	}
}

// The other products of Fortinet write much the same form with other names: log_id and pri, for logid and level. The
// numbers are their own, so nothing above applies to them. FortiWeb has eight digits, all others ten:
//
//	date=2018-01-23 time=16:18:15 log_id=0000000100 type=event subtype=config pri=information vd=root msg_id=39242021 user=admin ... msg=added ...
var reFortiLog = regexp.MustCompile(`(?:^|\s)log_id="?(?:\d{8}|\d{10})"?\s.*\btype="?[a-z]+"?\s.*\bsubtype=.*\bpri="?[a-z]+\b`)

// fortiProduct recognizes a log of FortiMail, FortiWeb, FortiADC, FortiManager or FortiAnalyzer.
func fortiProduct(rest string) bool {
	return strings.Contains(rest, "log_id=") && strings.Contains(rest, " pri=") && reFortiLog.MatchString(rest)
}

// fortiOwn is fortiEvents for the other products, by the whole number. FortiManager and FortiAnalyzer are in fortiOwnTail.
var fortiOwn = map[string]string{
	// FortiADC, system
	"0003000202": "reboot", "0003000203": "reboot", "0003000213": "config_change",
	"0003000240": "temp_high", "0003000241": "temp_high",
	"0003000243": "fan_fail", "0003000244": "fan_fail",
	"0003000245": "hw_fault", "0003000246": "hw_fault", "0003000247": "hw_fault", "0003000248": "hw_fault", "0003000249": "hw_fault", "0003000257": "hw_fault",
	"0003000273": "ha_switch", "0003000275": "ha_switch", "0003000279": "arp_conflict",
	"0003000281": "fw_session_full", "0008004000": "fw_session_full",
	"0005002014": "mem_high", "0005002020": "mem_high",
	"10000009": "reboot", // FortiWeb
	// FortiMail
	"0701000002": "login_fail", "0701000016": "login_fail", "0702000016": "reboot", "0702000017": "reboot", "0702000363": "hw_fault",
	"0703000095": "ha_switch", "0703000103": "ha_switch", "0703000127": "ha_switch", "0703000135": "ha_switch", "0703000142": "ha_switch",
}

// fortiOwnTail has the numbers of FortiManager and FortiAnalyzer without the type and the subtype in front. All of them
// are above 10000, where the event logs of the other products have none.
var fortiOwnTail = map[string]string{
	"036002": "reboot", "036003": "reboot", "037013": "login_fail", "032004": "login_fail",
	"024003": "ha_switch", "048002": "ha_switch", "048005": "ha_switch",
}

// fortiOwnTailOver are those of them that say a trouble is over: a device, a member of the cluster or a service is back.
var fortiOwnTailOver = set("011002", "024002", "037006", "038008")

// fortiOwnOver are the logs of the others that say a trouble is over. FortiADC gives most of them the severity of the fault.
var fortiOwnOver = set("0003000242", "0003000288", "0003000289", "0703000118", "0703000119")

// fortiOwnEvent is fortiEvent for the products that write log_id.
func (m *Message) fortiOwnEvent() (event string, over bool) {
	id := m.Mnemonic
	if e := fortiOwn[id]; e != "" || fortiOwnOver[id] {
		return e, fortiOwnOver[id]
	}
	if len(id) == 8 { // FortiWeb
		if m.Fields["type"] == "attack" {
			return "ids_attack", false
		}
		return "", false
	}
	if id[:2] == "00" {
		if e := fortiOwnTail[id[4:]]; e != "" || fortiOwnTailOver[id[4:]] {
			return e, e == ""
		}
	}
	low := strings.ToLower(m.Message)
	switch id {
	case "0002001800", "0007005000", "0007005001": // FortiADC: a gateway, a site or a server of the global load balancing
		switch {
		case strings.HasSuffix(low, " is up"), strings.HasSuffix(low, " is connected"), strings.HasSuffix(low, " is online"):
			return "", true
		case id == "0002001800":
			return "port_down", false // the check of a line to the internet, as the link monitor of FortiOS
		}
		return "a10_slb_down", false
	case "0002001801": // health check of a virtual server, or of a real server behind it
		switch {
		case strings.HasSuffix(strings.TrimRight(low, "."), " up"):
			return "", true
		case strings.HasPrefix(low, "virtual server"):
			return "a10_vip_down", false
		}
		return "a10_slb_down", false
	case "0005002010", "0005002011": // limits of a virtual server: "is out of source ports", "is recovered from source ports"
		if strings.Contains(low, "recovered from") {
			return "", true
		}
		if id == "0005002011" {
			return "fw_session_full", false
		}
	}
	if m.Fields["type"] == "attack" { // security logs of FortiADC
		switch id[:4] {
		case "0201":
			return "ddos_flood", false
		case "0200", "0202", "0204", "0205":
			return "ids_attack", false
		}
	}
	return "", false
}

// fortiText returns the text of a log, which is in the field msg. FortiADC writes it last and without quotes.
func (m *Message) fortiText(log string) string {
	if i := strings.LastIndex(log, " msg="); i >= 0 && m.Fields["logid"] == "" && !strings.HasPrefix(log[i+len(" msg="):], `"`) {
		return strings.TrimSpace(log[i+len(" msg="):])
	}
	return m.Fields["msg"]
}
