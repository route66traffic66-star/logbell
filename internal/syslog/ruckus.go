package syslog

import (
	"regexp"
	"strconv"
	"strings"
)

// FastIron, the system of the ICX switches of Ruckus and before that of Brocade, writes plain sentences. Nothing in them
// names the maker, and there is no number. So a log is taken for one of FastIron only when it is one of these, word for word:
//
//	System: Interface ethernet 1/1/29, state down
//	System: Stack unit 1 Power supply 2 is down
//	BGP Peer 192.0.2.1 DOWN (IDLE)
//
// "show logging" puts the time and the first letter of the level in front: "Jan 1 00:00:56:I:System: Stack unit 1 ...".
type ruckusText struct {
	re     *regexp.Regexp // groups: port, state, ip, user
	module string         // for a log that names none
	event  string         // what it stands for; empty leaves it to the words
	back   string         // and when its state is a good one; empty is a trouble that is over
}

// ruckusTexts are the logs by their first word.
var ruckusTexts = func() map[string][]ruckusText {
	texts := map[string][]ruckusText{}
	for _, t := range []struct{ words, re, module, event, back string }{
		{"interface", `^Interface (?P<port>[\w/ -]+?), (?:state|line protocol) (?P<state>down|up)\b`, "System", "port_down", "port_up"},
		{"logical", `^Logical link on (?:dynamic lag )?interface (?P<port>[\w/ -]+?) is (?P<state>down|up)\b`, "System", "port_down", "port_up"},
		{"stack", `^Stack unit \d+ Power supply \d+ is (?P<state>down|up)\b`, "System", "power_fail", ""},
		{"stack fan", `^(?:Stack unit \d+ )?Fan \d+[ ,].*, (?P<state>failed|ok)\b`, "System", "fan_fail", ""},
		{"stack", `^Stack unit \d+ has been (?P<state>deleted|added) (?:to|from) the stack system`, "Stack", "stack_split", ""},
		{"stack", `^Stack unit \d+ has been elected as ACTIVE unit of the stack system`, "Stack", "ha_switch", ""},
		{"stack", `^Stack unit \d+ has been assigned as STANDBY unit of the stack system`, "Stack", "none", ""},
		{"stack", `^Stack is operational due to (?:SWITCH|FAIL)-OVER`, "Stack", "ha_switch", ""},
		{"temperature", `^Temperature is over (?:warning|shutdown) level`, "System", "temp_high", ""},
		{"bgp peer", `^(?:BGP )?Peer (?P<ip>[0-9A-Fa-f.:]+) (?P<state>DOWN|UP) \([A-Z_ ]+\)`, "BGP", "bgp_down", "bgp_up"},
		{"no", `^No of prefixes received from BGP peer (?P<ip>[0-9A-Fa-f.:]+) exceeds maximum prefix-limit`, "BGP", "bgp_down", ""},
		{"no", `^No of prefixes received from BGP peer (?P<ip>[0-9A-Fa-f.:]+) exceeds warning limit`, "BGP", "none", ""},
		{"no", `^No Free Tcam Entry(?: available)?\.`, "System", "table_full", ""},
		{"ospf", `^OSPF nbr state changed, rid [^ ]+, nbr addr [^ ]+, nbr rid [^ ]+, state down\b`, "OSPF", "ospf_down", ""},
		{"ospf", `^OSPF nbr state changed, rid [^ ]+, nbr addr [^ ]+, nbr rid [^ ]+, state full\b`, "OSPF", "ospf_up", ""},
		{"ospf", `^OSPF nbr state changed, rid [^ ]+, nbr addr [^ ]+, nbr rid [^ ]+, state \w+`, "OSPF", "none", ""}, // on the way up
		{"ospf", `^OSPF LSDB (?:approaching )?overflow, rid |^OSPF LSA Overflow, LSA Type`, "OSPF", "table_full", ""},
		{"ospf", `^OSPF Memory Overflow`, "OSPF", "mem_high", ""},
		{"ospf", `^OSPF (?:virtual )?intf (?:authen failure|config error), rid `, "OSPF", "none", ""}, // two routers that do not agree, and no login
		{"isis", `^ISIS L[12] ADJACENCY (?P<state>DOWN|UP) [^ ]+ on circuit`, "ISIS", "isis_down", "isis_up"},
		{"vlan bpdu-guard", `^(?:VLAN \d+ )?BPDU-guard (?:on )?(?:interface|port) (?P<port>[\w/ -]+?) (?:detect|triggered) \(Received BPDU\), putting into err-disable state`, "STP", "port_errdisable", ""},
		{"vlan root", `^(?:VLAN \d+ Root-Protect Port [^ ]+,|Root Guard Port [^ ]+, VLAN \d+) (?P<state>inconsistent|consistent)\b`, "STP", "", ""},
		{"vlan", `^VLAN \d+ Port [^ ]+ STP State -> [A-Z]+ \(`, "STP", "", ""},
		{"vlan", `^VLAN \d+ (?:Bridge is |New )RootBridge:? [0-9a-fA-F.:]+ `, "STP", "stp_change", ""},
		{"bridge", `^Bridge (?:is new root|root changed|topology change), vlan `, "STP", "stp_change", ""},
		{"link", `^Link flaps on port (?P<port>[\w/ -]+?) exceeded threshold; port in err-disable state`, "ERR_DISABLE", "", ""},
		{"interface", `^Interface (?P<port>[\w/ -]+?), err-disable recovery timeout`, "ERR_DISABLE", "over", ""},
		{"poe", `^PoE (?:Severe |Fatal )?Error: `, "PoE", "poe_fault", ""},
		{"poe:", `^PoE: Power disabled on port [^ ]+ because of admin off`, "PoE", "none", ""},
		{"dup", `^Dup IP (?P<ip>[0-9A-Fa-f.:]+) detected, sent from MAC [0-9a-f.]+ interface (?P<port>[\w/]+)`, "System", "arp_conflict", ""},
		{"local transit", `^(?:Local|Transit) (?:ICMP|TCP) (?:in interface [^ ]+ )?exceeds \d+ burst packets, stopping for \d+ seconds`, "System", "ddos_flood", ""},
		{"authentication", `^Authentication shut down (?P<port>[\w/ -]+?) due to DOS attack`, "System", "ddos_flood", ""},
		{"module", `^Module was (?P<state>removed|inserted) (?:to|from) slot \d+`, "System", "hw_fault", ""},
		{"module", `^Module in slot \d+ encountered `, "System", "hw_fault", ""},
		{"latched", `^Latched (?:low |high )?(?:RX Power|TX Power|TX Bias Current|Supply Voltage|Temperature) (?:warning|alarm)[a-z ]*, port (?P<port>[\w/]+)`, "System", "optic_alarm", ""},
		{"optic", `^Optic is not Brocade-qualified`, "System", "optic_alarm", ""},
		{"snmp", `^SNMP Auth\. failure, intruder IP: (?P<ip>[0-9A-Fa-f.:]+)`, "Security", "login_fail", ""},
		{"telnet ssh web", `^(?:telnet|SSH|Web) access (?:by (?P<user>[^ ]+) )?from src IP (?P<ip>[0-9A-Fa-f.:]+), src MAC [^ ]+ rejected, \d+ attempt`, "Security", "login_fail", ""},
		{"telnet ssh console", `^(?:telnet|SSH|console) login by (?P<user>[^ ]+) (?:from src IP (?P<ip>[0-9A-Fa-f.:]+), src MAC [^ ]+ )?to [A-Z]+ EXEC mode`, "Security", "login_ok", ""},
		{"startup-config", `^startup-config was changed\b(?: by (?P<user>[^ ]+))?`, "System", "config_change", ""},
		{"vrrp", `^VRRP intf state changed, intf [^ ]+, vrid \d+, state \w+`, "VRRP", "", ""},
	} {
		re := regexp.MustCompile("(?i)" + t.re)
		for _, w := range strings.Fields(t.words) {
			texts[w] = append(texts[w], ruckusText{re, t.module, t.event, t.back})
		}
	}
	return texts
}()

// ruckusTags are the parts of the system that stand in front of a log.
var ruckusTags = set("", "system", "stack", "stp", "mstp", "security", "err_disable", "bgp", "ospf", "isis", "vrrp", "poe")

// ruckusGood are the states that say all is well.
var ruckusGood = set("up", "ok", "added", "inserted", "consistent")

var (
	reRuckusLead = regexp.MustCompile(`^([A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d):([ACDEIMNW]):(?:([A-Za-z_]+): )?(.*)$`)
	reRuckusUnit = regexp.MustCompile(`^(?:[\w.-]+ : |U\d+-MSG: )`) // the name of the switch, or the unit of the stack
	reRuckusHeat = regexp.MustCompile(`^(?:Stack unit \d+ )?Temperature (-?[\d.]+) C degrees, warning level ([\d.]+) C degrees, shutdown level [\d.]+ C degrees`)

	ruckusLevels = map[string]int{"M": 0, "A": 1, "C": 2, "E": 3, "W": 4, "N": 5, "I": 6, "D": 7} // M is emergency
)

// ruckusLog finds which log of FastIron a text is, and its groups.
func ruckusLog(text string) (t ruckusText, groups []string, ok bool) {
	word, _, _ := strings.Cut(text, " ")
	for _, t := range ruckusTexts[strings.ToLower(word)] {
		if v := t.re.FindStringSubmatch(text); v != nil {
			return t, v, true
		}
	}
	if v := reRuckusHeat.FindStringSubmatch(text); v != nil {
		t = ruckusText{module: "System", event: "none"}
		now, err := strconv.ParseFloat(v[1], 64)
		limit, err2 := strconv.ParseFloat(v[2], 64)
		if err == nil && err2 == nil && now >= limit {
			t.event = "temp_high"
		}
		return t, nil, true
	}
	return t, nil, false
}

// group returns what a named group of the text matched.
func (t ruckusText) group(name string, groups []string) string {
	if t.re == nil {
		return ""
	}
	if i := t.re.SubexpIndex(name); i > 0 {
		return groups[i]
	}
	return ""
}

// ruckus recognizes a log of an ICX switch, and returns the text of it.
func (m *Message) ruckus(rest string) (text string, ok bool) {
	module, level := m.Module, -1
	text = rest
	if module == "" && len(rest) > 16 && rest[3] == ' ' {
		if v := reRuckusLead.FindStringSubmatch(rest); v != nil {
			level, module, text = ruckusLevels[v[2]], v[3], v[4]
			m.Time = parse3164Time(v[1], m.Received)
		}
	}
	if !ruckusTags[strings.ToLower(module)] {
		return "", false
	}
	text = reRuckusUnit.ReplaceAllString(text, "")
	t, groups, ok := ruckusLog(text)
	if !ok {
		return "", false
	}
	if module == "" {
		module = t.module
	}
	if level >= 0 {
		m.Severity = level
	}
	m.Vendor, m.Module, m.Known = "ruckus", module, true
	for name, field := range map[string]string{"port": "interface", "ip": "src_ip", "user": "user"} {
		if v := t.group(name, groups); v != "" && (name != "ip" || t.event == "login_fail" || t.event == "login_ok") {
			m.addField(field, strings.ReplaceAll(v, " ", ""))
		}
	}
	return text, true
}

// ruckusEvent tells which event a log of an ICX switch stands for, and whether it says that a trouble is over.
func (m *Message) ruckusEvent() (event string, over bool) {
	t, groups, ok := ruckusLog(m.Message)
	switch {
	case !ok:
		return "", false
	case t.event == "over":
		return "", true
	case ruckusGood[strings.ToLower(t.group("state", groups))]:
		return t.back, t.back == ""
	}
	return t.event, false
}
