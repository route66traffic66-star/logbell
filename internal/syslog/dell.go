package syslog

import (
	"regexp"
	"strings"
)

// Dell SmartFabric OS10 puts the name of the event after its own name, or on the switch itself after the severity:
//
//	Jan  4 19:13:50 OS10 dn_eqm[1754]: Node.1-Unit.1:PRI:notice [os10:publish], %Dell EMC (OS10) %log-notice:EQM_PSU_DETECTED: Power supply unit present PSU 1
//	<165>1 2020-11-24T16:36:34.268813+03:00 sw1 dn_alm 852 - - Node.1-Unit.1:PRI [event], Dell EMC (OS10) %IFM_OSTATE_DN: Interface operational state is down :ethernet1/1/1
//	Jun  1 05:02:09 %Node.1-Unit.1:PRI:OS10 %log-crit:EQM_FAN_AIRFLOW_MISMATCH: MAJOR ALARM ...
var (
	reOS10     = regexp.MustCompile(`(?s)\bDell(?: EMC)? \(OS10\) %(?:log-([a-z]+):)?([A-Z][\w-]*): *(.*)$`)
	reOS10Node = regexp.MustCompile(`(?s)^%Node\.\d+-Unit\.\d+:PRI:([^\s:]+) %log-([a-z]+):([A-Z][\w-]*): *(.*)$`)
)

// os10 recognizes a log of Dell OS10, and returns the text of it. The module is the first word of the event's name: EQM
// for the parts of the switch, IFM for the ports, VLT for the pair of switches.
func (m *Message) os10(rest string) (text string, ok bool) {
	var level, name string
	if v := submatchIf(strings.Contains(rest, "(OS10) %"), reOS10, rest); v != nil {
		level, name, text = v[1], v[2], v[3]
	} else if v := submatchIf(strings.HasPrefix(rest, "%Node."), reOS10Node, rest); v != nil {
		level, name, text = v[2], v[3], v[4]
		if m.Host == "" {
			m.Host = v[1]
		}
	} else {
		return "", false
	}
	m.Vendor, m.Mnemonic, m.Known = "dell", name, true
	m.Module = name
	if i := strings.IndexAny(name, "_-"); i > 0 {
		m.Module = name[:i]
	}
	if lv, ok := levelWords[level]; ok {
		m.Severity = lv
	}
	if m.Module == "IFM" { // "Interface operational state is down :vlan100"
		if i := strings.LastIndex(text, ":"); i >= 0 {
			if port := strings.TrimSpace(text[i+1:]); port != "" && !strings.Contains(port, " ") {
				m.addField("interface", port)
			}
		}
	}
	return text, true
}

// dellEvents is which event the name of a log of OS10 stands for. The warnings of optical modules are in dellEvent.
var dellEvents = map[string]string{
	"EQM_FAN_FAULT_MINOR": "fan_fail", "EQM_FAN_FAULT_MAJOR": "fan_fail", "EQM_FAN_TRAY_OFF": "fan_fail", "EQM_FANTRAY_FAULT": "fan_fail",
	"EQM_FANTRAY_NOT_PRESENT": "fan_fail", "EQM_ALL_FANTRAY_ABSENT": "fan_fail", "EQM_ALL_FANTRAY_FAULT": "fan_fail",
	"EQM_PSU_OFF": "power_fail", "EQM_PSU_FAULT": "power_fail", "EQM_PSU_FAULT_CRIT": "power_fail", "EQM_PSU_NOT_PRESENT": "power_fail",
	"EQM_MORE_PSU_ABSENT": "power_fail", "EQM_MORE_PSU_FAULT": "power_fail",
	"EQM_TML_WARN_CROSSED": "temp_high", "EQM_TML_MINOR_CROSSED": "temp_high", "EQM_TML_MAJOR_CROSSED": "temp_high", "EQM_TML_CRIT_CROSSED": "temp_high",
	"EQM_FAN_AIRFLOW_MISMATCH": "hw_fault", "EQM_UNIT_DOWN": "hw_fault", "EQM_UNIT_SHUTDOWN": "hw_fault", "EQM_LPC_FAULT": "hw_fault",
	"EQM_RELOAD_WARNING": "reboot", "EQM_UNIT_RESET": "reboot", "EQM_UNIT_RETRY_RESET": "reboot", "EQM_SYSTEM_RELOAD": "reboot", "NDM_SYSTEM_RELOAD": "reboot",
	"EQM_MEDIA_NOT_PRESENT": "optic_alarm",
	"IFM_OSTATE_DN":         "port_down", "IFM_OSTATE_UP": "port_up", "IFM_ASTATE_DN": "port_admin_down", "IFM_ASTATE_UP": "none",
	"BGP_NBR_BKWD_STATE_CHG": "bgp_down", "BGP_NBR_NOTIFY_EST_STATE": "bgp_up",
	"VLT_PEER_DOWN": "stack_split", "VLT_HB_DOWN": "stack_split", "VLT_VLTi_LINK_DOWN": "stack_split",
	"VLT_PORT_CHANNEL_DOWN": "port_down", "VLT_PORT_CHANNEL_UP": "port_up", "VLT_PORT_ERROR_DISABLED": "port_errdisable",
	"PM_SYS_UTIL_HI":     "cpu_high",
	"STP_BPDU_GUARD_ERR": "port_errdisable",
	"MAC-MOVE-VIOLATION": "loop", "MAC-LEARN-LIMIT-VIOLATION": "port_errdisable",
	"PASSWORD_CHANGE": "config_change", "USER_ROLE_CHANGE": "config_change",
}

// dellOver are the logs that say a trouble is over.
var dellOver = set("EQM_FAN_TRAY_DETECTED", "EQM_PSU_DETECTED", "EQM_MEDIA_PRESENT", "EQM_UNIT_UP", "VLT_PEER_UP", "VLT_HB_UP", "VLT_VLTi_LINK_UP",
	"PM_SYS_UTIL_LO", "PM_PROC_UTIL_LO", "STP_BPDU_GUARD_CLR", "LACP_PORT_GROUPED")

// dellEvent tells which event the name of a log of OS10 stands for, and whether it says that a trouble is over.
func (m *Message) dellEvent() (event string, over bool) {
	if dellOver[m.Mnemonic] {
		return "", true
	}
	if e := dellEvents[m.Mnemonic]; e != "" {
		return e, false
	}
	// EQM_MEDIA_RX_POWER_LOW_WARNING, EQM_MEDIA_TEMP_HIGH: what the optical module measures is out of its limits
	if strings.HasPrefix(m.Mnemonic, "EQM_MEDIA_") && (strings.Contains(m.Mnemonic, "_HIGH") || strings.Contains(m.Mnemonic, "_LOW")) {
		return "optic_alarm", false
	}
	return "", false
}
