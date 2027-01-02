package syslog

import "strings"

// paloEvents is which event the event ID of a system log of PAN-OS stands for. It is the ninth field:
//
//	1,2026/12/10 10:00:00,001801001234,SYSTEM,routing,0,2026/12/10 10:00:00,,routed-BGP-peer-left-established,,0,0,general,high,"BGP peer session left established state. ..."
var paloEvents = map[string]string{
	"fan-failure": "fan_fail", "fan-removed": "fan_fail",
	"ps-failure": "power_fail", "insufficient-power": "power_fail",
	"Content Engine Failure": "hw_fault", "Thermal Failure": "hw_fault", "pair-disappeared": "hw_fault",
	"routed-BGP-peer-left-established": "bgp_down", "routed-BGP-peer-enter-established": "bgp_up",
	"routed-OSPF-neighbor-down": "ospf_down", "routed-OSPF-neighbor-full": "ospf_up",
	"expired-time": "bfd_down", "neighbor-down": "bfd_down", "admin-down": "none",
	"tunnel-status-down": "vpn_down", "tunnel-recur-routing": "vpn_down",
	"ike-nego-p1-fail-common": "vpn_down", "ike-nego-p1-fail-psk": "vpn_down", "ikev2-nego-ike-fail": "vpn_down",
	"satd-portal-connect-failed": "vpn_down", "satd-gateway-connect-failed": "vpn_down",
	"ipsec-key-expire":     "none",                                            // each key has a lifetime, and the next one is there before its end
	"path-monitor-failure": "port_down", "sdwan-vif-status-down": "port_down", // as the link monitor of FortiOS
	"route-table-capacity":            "table_full",
	"duplicated-IPv6-address-found":   "arp_conflict",
	"cluster-entered-split-brain":     "stack_split",
	"tac-login":                       "login_fail",
	"ha-sync-failure":                 "none",
	"routed-BGP-peer-restarted":       "none", // a graceful restart keeps the routes
	"routed-BGP-peer-prefix-exceeded": "none",
}

// paloOver are the event IDs that say a trouble is over.
var paloOver = set("tunnel-status-up", "path-monitor-recovery", "sdwan-vif-status-up", "ps-inserted", "fan-inserted", "auth-server-up", "ike-nego-p1-succ")

// paloTexts are system logs whose event ID is only "general" or empty.
var paloTexts = []struct{ text, event string }{
	{"chassis master alarm: cleared", ""},
	{"traffic and logging resumed", ""},
	{"chassis master alarm: fan", "fan_fail"},
	{"chassis master alarm: power", "power_fail"},
	{"chassis master alarm: temperature", "temp_high"},
	{"due to missing fan tray", "fan_fail"},
	{"fan tray is missing", "fan_fail"},
	{"for thermal temperature", "temp_high"},
	{"out of memory condition detected", "mem_high"},
	{"memory error detected", "hw_fault"},
	{"drive error detected", "hw_fault"},
	{"no raid disk pair available", "hw_fault"},
	{"no valid dataplane ports found", "hw_fault"},
	{"nat dipp fallback", "fw_session_full"},
	{"cluster leaves split-brain mode", ""},
}

// paloThreats are the subtypes of a threat log that report an attack. The others say which addresses, files and words
// were seen or blocked.
var paloThreats = set("vulnerability", "virus", "ml-virus", "wildfire-virus", "spyware", "scan")

// paloEvent tells which event a log of PAN-OS stands for, and whether it says that a trouble is over.
func (m *Message) paloEvent() (event string, over bool) {
	kind := strings.SplitN(m.Message, ",", 5)
	if len(kind) < 5 {
		return "", false
	}
	switch kind[3] {
	case "THREAT":
		if strings.Contains(m.Message, ",informational,") {
			return "none", false
		}
		if m.Module == "flood" {
			return "ddos_flood", false
		}
		if paloThreats[m.Module] {
			return "ids_attack", false
		}
		return "", false
	case "SYSTEM":
	default:
		return "", false
	}
	low := strings.ToLower(head(m.Message, classifyMax))
	for _, t := range paloTexts {
		if strings.Contains(low, t.text) {
			return t.event, t.event == ""
		}
	}
	if paloOver[m.Mnemonic] {
		return "", true
	}
	return paloEvents[m.Mnemonic], false
}
