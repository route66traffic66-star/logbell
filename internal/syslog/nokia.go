package syslog

import (
	"regexp"
	"strings"
)

// Nokia SR OS, the system of the 7750 SR, 7450 ESS, 7950 XRS and 7705 SAR, writes all its logs in one form:
//
//	<186>Jan  2 18:43:23 10.221.38.108 TMNX: 18 Base CHASSIS-MAJOR-tmnxEqCardRemoved-2003 [Card 1]:  Class IO Module : removed
//
// After the host come a prefix, which is TMNX, another word or nothing; a number that counts the logs; the router
// instance; then the application, the severity, and the name and the number of the event. In brackets is what it is about.
var reNokia = regexp.MustCompile(`(?s)^(?:[\w.-]{0,32}: )?\d+ (?:[\w.-]+ ){1,3}([A-Z][A-Z0-9_]*)-(CRITICAL|MAJOR|MINOR|WARNING|CLEARED|INDETERMINATE)-([A-Za-z]\w*)-(\d{4}) \[(.*?)\]: *(.*)$`)

// nokiaSeverity is what SR OS makes of its severities in the number of the syslog header.
var nokiaSeverity = map[string]int{"CRITICAL": 1, "MAJOR": 2, "MINOR": 3, "WARNING": 4, "CLEARED": 6, "INDETERMINATE": 6}

// nokia recognizes a log of SR OS, and returns what it is about and the text.
func (m *Message) nokia(rest string) (text string, ok bool) {
	v := submatchIf(strings.Contains(rest, "]: "), reNokia, rest)
	if v == nil {
		return "", false
	}
	m.Vendor, m.Module, m.Mnemonic, m.Severity, m.Known = "nokia", v[1], v[3], nokiaSeverity[v[2]], true
	m.addField("subject", v[5])
	switch m.Mnemonic { // "Interface 1/1/1 is not operational"
	case "linkDown", "linkUp":
		m.addField("interface", v[5])
		m.addField("state", strings.ToLower(strings.TrimPrefix(m.Mnemonic, "link")))
	}
	return "[" + v[5] + "]: " + v[6], true
}

// nokiaEvents is which event the name of a log stands for, where its text does not say so in words that are known. Names
// that end with Clear say that a trouble is over, see nokiaEvent.
var nokiaEvents = map[string]string{
	"tmnxEqCardFailure": "hw_fault", "tmnxEqCardRemoved": "hw_fault", "tmnxEqWrongCard": "hw_fault",
	"tmnxEqCardPChipError": "hw_fault", "tmnxEqCardPChipMemoryEvent": "hw_fault", "tmnxEqCardPChipCamEvent": "hw_fault",
	"tmnxEqCardChipIfDownEvent": "hw_fault", "tmnxEqDataPathFailureProtImpact": "hw_fault", "tmnxEqMdaIngrXplError": "hw_fault",
	"tmnxEqLowSwitchFabricCap": "hw_fault", "tChassisAirflowDirMismatch": "hw_fault",
	"tmnxEnvTempTooHigh": "temp_high", "tmnxEqPowerSupplyFailureOvt": "temp_high",
	"tmnxEqFanFailure":              "fan_fail",
	"tmnxEqPowerSupplyFailureInput": "power_fail", "tmnxEqPowerSupplyFailureOutput": "power_fail", "tmnxEqPowerSupplyInputFeedAlm": "power_fail",
	"tmnxEqPowerSupplyFailureAc": "power_fail", "tmnxEqPowerSupplyFailureDc": "power_fail", "tmnxEqPowerSupplyPemACRectAlm": "power_fail",
	"tmnxEqPowerSupplyRemoved": "power_fail", "tmnxEqPowerLostCapacity": "power_fail", "tmnxEqPowerOverloadState": "power_fail",
	"tmnxModuleMallocFailed": "mem_high", "bgpNoMemoryPeer": "mem_high",
	"tmnxRedCpmActive": "ha_switch", "tmnxRedSingleCpm": "ha_switch", "vrrpTrapNewMaster": "ha_switch", "tmnxVrrpBecameBackup": "ha_switch",
	"mdCommitSucceeded": "config_change", "ssiSaveConfigSucceeded": "config_change",
	"linkDown": "port_down", "linkUp": "port_up",
	"etherLoopDetected": "loop", "sapTlsMacMoveExceeded": "loop",
	"digitalDiagnosticMonitorFailed": "optic_alarm", "SFPStatusModuleFault": "optic_alarm", "SFPStatusFailure": "optic_alarm", "SFPStatusUnsupported": "optic_alarm",
	"bgpEstablishedNotification": "bgp_up", "tBgpNgEstablished": "bgp_up",
	"tmnxVRtrArpLmt": "table_full", "tmnxCardResMacFdbHighUsgSet": "table_full", "tBgpFibResourceFailPeer": "table_full",
	"tmnxNatIsaMemberSessionUsageHigh": "fw_session_full",
	"cli_user_login_failed":            "login_fail", "cli_user_login_max_attempts": "login_fail", "ssh_user_login_failed": "login_fail",
	"ssh_user_login_max_attempts": "login_fail", "ftp_user_login_failed": "login_fail", "ftp_user_login_max_attempts": "login_fail",
	// a service on a port follows the port, which has a log of its own; the path of a label switched path moves to another
	"sapStatusChanged": "none", "vRtrMplsLspDown": "none", "vRtrMplsLspPathDown": "none",
	// "sending notification: code 6 subcode 2": what was said to a neighbour or by it, before the log that it is lost
	"sendNotification": "none", "receiveNotification": "none",
}

// nokiaOver are the logs without Clear in the name that say a trouble is over.
var nokiaOver = set("etherAlarmClear", "etherLoopCleared", "tmnxVRtrBfdSessExtUp", "vRtrMplsLspUp", "vRtrMplsLspPathUp",
	"tmnxMcPeerEPOperUp", "tmnxOspfOverloadExited", "tmnxEqPowerSupplyInserted", "tmnxEqCardInserted", "SFPInserted", "ssiSyncConfigOK")

// nokiaEvent tells which event the name of a log of SR OS stands for, and whether it says that a trouble is over.
func (m *Message) nokiaEvent() (event string, over bool) {
	name := m.Mnemonic
	if nokiaOver[name] || strings.HasSuffix(name, "Clear") || strings.HasSuffix(name, "Cleared") || strings.HasSuffix(name, "Clr") {
		return "", true
	}
	if e := nokiaEvents[name]; e != "" {
		return e, false
	}
	low := strings.ToLower(m.Message)
	switch name {
	case "bgpBackwardTransNotification", "tBgpNgBackwardTransition":
		// A neighbour that cannot be reached goes back from CONNECT to IDLE again and again. It is lost once, from ESTABLISHED.
		if strings.Contains(low, "from higher state established") {
			return "bgp_down", false
		}
		return "none", false
	case "vRtrLdpNgSessionStateChange":
		if strings.Contains(low, "session state is nonexistent") {
			return "ldp_down", false
		}
		return "none", false
	case "tmnxStateChange": // "Status of Card 1 changed administrative state: inService, operational state: outOfService"
		if strings.Contains(low, "administrative state: inservice") && (strings.Contains(low, "operational state: outofservice") || strings.Contains(low, "operational state: failed")) {
			return "hw_fault", false
		}
		return "none", false
	case "tmnxMcRedundancyPeerStateChanged": // "The MC-LAG operational status of peer 10.0.0.2 changed to down"
		if lastState(low) != "down" {
			return "none", false
		}
		return "stack_split", false
	}
	return "", false
}
