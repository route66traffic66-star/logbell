package syslog

import "strings"

// f5Events is which event the number of a BIG-IP log stands for. "01070638:5: Pool ... member ... monitor status down." has
// the number in front and the severity after it.
var f5Events = map[string]string{
	"01071682": "a10_vip_down", // virtual server has become unavailable
	"01010028": "a10_slb_down", // no members available for pool
	// failover: standby, active, offline for a traffic group; nothing heard from the other device
	"010c0018": "ha_switch", "010c0019": "ha_switch", "010c003e": "ha_switch", "01340011": "ha_switch", "010c0052": "ha_switch", "010c0053": "ha_switch", "010c0054": "ha_switch", "010c0055": "ha_switch",
	"010c007e": "ha_switch", "010c0083": "ha_switch", "01340002": "ha_switch",
	// out of source ports or addresses, and connection limits
	"01010201": "fw_session_full", "01670021": "fw_session_full", "01200012": "fw_session_full", "01200017": "fw_session_full",
	"010d0006": "power_fail", "012a0021": "power_fail", "012a0058": "power_fail",
	"010d0005": "fan_fail", "010d0010": "fan_fail", "010d0004": "temp_high",
	"010d0009": "hw_fault", "010d0017": "hw_fault", "012a0012": "hw_fault", "012a0013": "hw_fault", "013a0018": "hw_fault",
	"01010004": "mem_high", "01010290": "mem_high", "011e0002": "mem_high", "011e0003": "mem_high",
	"01010038": "ddos_flood", "01010055": "ddos_flood", "01010292": "ddos_flood", "01010240": "ddos_flood", "01010252": "ddos_flood", "01010343": "ddos_flood", "01310001": "ddos_flood",
	"01070827": "login_fail", "01490508": "sslvpn_limit",
	"01160018": "none", // a link inside the chassis
}

// f5Over are the numbers that say a trouble is over.
var f5Over = set("01071681", "01010221", "01340001", "01010291", "01010241", "01010253", "01010344", "01140030", "01160009", "01160017")

// f5Event tells which event a log of BIG-IP stands for, and whether it says that a trouble is over.
func (m *Message) f5Event() (event string, over bool) {
	if f5Over[m.Mnemonic] {
		return "", true
	}
	if e := f5Events[m.Mnemonic]; e != "" {
		return e, false
	}
	low := strings.ToLower(head(m.Message, classifyMax))
	switch m.Mnemonic {
	case "01070638", "01070640", "01070727", "01070728", "01060145": // a pool member or a node, by its monitor
		switch {
		case strings.Contains(low, "monitor status down"):
			return "a10_slb_down", false
		case strings.Contains(low, "monitor status up"):
			return "", true
		}
		return "none", false // disabled by an operator, or not checked
	case "01140029": // "HA proc_running bd fails action is go offline and down links."
		if strings.Contains(low, "offline") {
			return "ha_switch", false
		}
	case "010c007f": // "Receiving status updates from peer device /Common/bigip2 (192.0.2.2) (Online)."
		if strings.Contains(low, "(online)") {
			return "", true
		}
	case "01490102": // "Access policy result: Logon_Deny"
		if strings.Contains(low, "logon_deny") {
			return "sslvpn_auth_fail", false
		}
	}
	return "", false
}
