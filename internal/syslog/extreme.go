package syslog

import (
	"regexp"
	"strings"
	"time"
)

// ExtremeXOS and Switch Engine, the systems of Extreme switches, put the severity and the name of the event in angle
// brackets. This is how the switch shows a log, and how it sends one with "event-name condition":
//
//	12/21/2021 09:35:01.45 <Warn:EPM.UnexpctRebootDtect> Booting after System Failure.
//	May 29 12:17:20 SNTP: <Warn:SNTP.RslvSrvrFail> The SNTP server parameter value (...) can not be resolved.
//
// A syslog server gets no name unless the format is changed, only the component in front, "SNTP: <Warn> The SNTP server
// ...". Then the text has to tell which event it is, see exosTexts.
var reEXOS = regexp.MustCompile(`(?s)^(?:(\d\d/\d\d/\d{4} \d\d:\d\d:\d\d)(?:\.\d+)? )?(?:([A-Za-z][\w.]*): )?<(Crit|Erro|Warn|Noti|Info|Summ|Verb|Data)(?::([A-Za-z][\w.-]*))?> ?(.*)$`)

var exosSeverity = map[string]int{"Crit": 2, "Erro": 3, "Warn": 4, "Noti": 5, "Info": 6, "Summ": 7, "Verb": 7, "Data": 7}

// exosComponents are the parts of the system that write logs, as they stand in front of a log without a name.
var exosComponents = set("aaa", "bfd", "cm", "dm", "dosprot", "eaps", "elrp", "epm", "exsshd", "hal", "kern", "lacp", "log", "nm", "ospf", "poe", "sntp", "stp", "vlan", "vrrp", "vsm")

// exos recognizes a log of ExtremeXOS, and returns the text of it.
func (m *Message) exos(rest string) (text string, ok bool) {
	v := submatchIf(strings.Contains(rest, "<") && strings.Contains(rest, ">"), reEXOS, rest)
	if v == nil {
		return "", false
	}
	name := v[4]
	if _, known := exosEvents[name]; !known && !exosOver[name] {
		if n := exosName(v[5]); n != "" {
			name = n
		}
	}
	if name == "" { // the component in front is all there is, and others also write "<Info> ..."
		if name = v[2]; name == "" {
			name = m.Module
		}
		part, _, _ := strings.Cut(strings.ToLower(name), ".")
		if !exosComponents[part] {
			return "", false
		}
	}
	if v[1] != "" && m.Time.Equal(m.Received) { // no header said when
		if t, err := time.ParseInLocation("01/02/2006 15:04:05", v[1], time.Local); err == nil {
			m.Time = t
		}
	}
	m.Vendor, m.Severity, m.Known = "extreme", exosSeverity[v[3]], true
	m.Module, _, _ = strings.Cut(name, ".")
	if m.Mnemonic = name; !strings.Contains(name, ".") {
		m.Mnemonic = ""
	}
	return v[5], true
}

// exosTexts finds the name of an event from the text of a log that came without one: the words, in this order.
var exosTexts = []struct {
	name  string
	words []string
}{
	{"vlan.msgs.portLinkStateDown", []string{"Port ", " link down"}},
	{"vlan.msgs.portLinkStateUp", []string{"Port ", " link UP at speed "}},
	{"vlan.msgs.PortLinkFlapActDsblPort", []string{"Port ", " is disabled for excessive link flapping"}},
	{"vlan.msgs.PortLinkFlapActLogEvent", []string{"Port ", " link-flap detection operational status is "}},
	{"vlan.msgs.FldRateOutActDsblPort", []string{"Port ", " disabled by Flood Control Rate Limit"}},
	{"vlan.msgs.FldRateOutActLogEvent", []string{"Ingress traffic on port ", " exceeded a Flood Control Limit"}},
	{"STP.DsblPortLoopDtect", []string{"Loop Detected on Edge Safeguard Port"}},
	{"STP.DsblPortBrdgDtect", []string{"BPDU Restrict Port", " has received a bpdu"}},
	{"STP.EnblPortTimerExp", []string{"Port (", " is re-enabled as the disable time out has expired"}},
	{"ELRP.Report.Message", []string{" transmitted, ", " received, ingress slot:port ("}},
	{"AAA.authPass", []string{"Login passed for user "}},
	{"AAA.authFail", []string{"Login failed due to invalid username/password for user "}},
	{"AAA.accountLockedOut", []string{"Account for user ", " locked out"}},
	{"AAA.createAccount", []string{"User '", "' created ", " account for user '"}},
	{"AAA.deleteAccount", []string{"User '", "' deleted account of user '"}},
	{"AAA.changePass", []string{"User '", "' changed password for user '"}},
	{"EPM.UnexpctRebootDtect", []string{"Booting after System Failure"}},
	{"EPM.cpu", []string{"CPU utilization monitor: process ", " consumes "}},
	{"EPM.oomkill", []string{"Excessive memory usage, terminate process "}},
	{"HAL.Sys.FanTrayFail", []string{"Fan tray ", " has failed"}},
	{"HAL.Sys.TempCritical", []string{"Chassis air intake temperature ", " is out of operating range"}},
	{"HAL.Sys.TempWarning", []string{"Chassis air intake temperature ", "System shutdown may occur"}},
	{"HAL.Sys.RebootOverHeat", []string{"Rebooting the switch because it has overheated"}},
	{"NM.NodeStateFail", []string{" has failed for the reason of "}},
	{"VSM.RmtMLAGPeerDown", []string{"Peer ", ":: Peer is down"}},
	{"VSM.RmtMLAGPeerUp", []string{"Peer ", ":: Peer is active"}},
	{"VSM.RmtMLAGPortDown", []string{"Peer ", ":: Remote port of MLAG identifier ", " is down"}},
	{"VSM.RmtMLAGPortUp", []string{"Peer ", ":: Remote port of MLAG identifier ", " is up"}},
	{"VSM.LocMLAGPortDown", []string{"Local port ", " of MLAG identifier ", " is down"}},
	{"POE.power_exceeded", []string{"Power usage exceeding threshold for slot "}},
	{"POE.power_cleared", []string{"Power usage threshold condition cleared"}},
	{"POE.power_denied", []string{"Port ", " was denied power"}},
	{"POE.port_fault", []string{"Port ", " has encountered a fault condition"}},
	{"ospf.neighbor.ChgState", []string{"Changing the state of neighbor rtid "}},
}

func exosName(text string) string {
	text = head(text, classifyMax)
next:
	for _, t := range exosTexts {
		rest := text
		for _, w := range t.words {
			i := strings.Index(rest, w)
			if i < 0 {
				continue next
			}
			rest = rest[i+len(w):]
		}
		return t.name
	}
	return ""
}

// exosEvents is which event the name of a log stands for. An empty one has its event in the text, see exosEvent.
var exosEvents = map[string]string{
	"HAL.Sys.FanTrayFail": "fan_fail", "HAL.Sys.InitFanTrayFail": "fan_fail", "HAL.Sys.FanTrayCommTimeout": "fan_fail", "HAL.Sys.FanTrayCommTimeoutNotif": "fan_fail",
	"HAL.Sys.ShutDwnTempRangeExcd": "temp_high", "HAL.Sys.TempCritical": "temp_high", "HAL.Sys.TempWarning": "temp_high", "HAL.Sys.RebootOverHeat": "temp_high",
	"HAL.Sys.CardInVoltHigh": "hw_fault", "HAL.Sys.CardInVoltLow": "hw_fault", "HAL.Sys.IntPortDown": "hw_fault",
	"NM.NodeStateFail": "hw_fault", "DM.DtectRebootLoop": "hw_fault", "DM.DsblSlotShutDown": "hw_fault",
	"DM.AllocMemFail": "mem_high", "EPM.oom": "mem_high", "EPM.oomkill": "mem_high",
	"EPM.cpu": "cpu_high", "EPM.UnexpctRebootDtect": "reboot",
	"STP.DsblPortLoopDtect": "loop", "STP.DsblPortBrdgDtect": "port_errdisable",
	"vlan.msgs.portLinkStateDown": "port_down", "vlan.msgs.portLinkStateUp": "port_up",
	"vlan.msgs.PortLinkFlapActLogEvent": "port_flap", "vlan.msgs.PortLinkFlapActDsblPort": "port_flap",
	"vlan.msgs.FldRateOutActLogEvent": "loop", "vlan.msgs.FldRateOutActDsblPort": "loop",
	"vlan.msgs.RstrctTrnscvr": "optic_alarm",
	"AAA.authPass":            "login_ok", "AAA.authFail": "login_fail", "AAA.accountLockedOut": "login_fail",
	"AAA.createAccount": "config_change", "AAA.deleteAccount": "config_change", "AAA.changePass": "config_change", "AAA.accountMod": "config_change",
	"VSM.RmtMLAGPeerDown": "stack_split",
	"VSM.LocMLAGPortDown": "port_down",
	"VSM.RmtMLAGPortDown": "none", // a port of the other switch, which reports it itself
	"POE.power_exceeded":  "poe_fault", "POE.power_denied": "poe_fault", "POE.port_fault": "poe_fault",
	"ELRP.Report.Message": "", "ospf.neighbor.ChgState": "", "DM.SensorAlarmDtect": "",
}

// exosOver are the logs that say a trouble is over.
var exosOver = set("STP.EnblPortTimerExp", "VSM.RmtMLAGPeerUp", "VSM.RmtMLAGPortUp", "POE.power_cleared", "HAL.Sys.CardInVoltNorm", "HAL.Sys.FanTrayCommRestoreNotif")

var (
	reELRP     = regexp.MustCompile(`transmitted, ([0-9]+) received`)
	reEXOSOSPF = regexp.MustCompile(`to state = ([A-Z0-9_]+)`)
)

// exosEvent tells which event the name of a log stands for, and whether it says that a trouble is over.
func (m *Message) exosEvent() (event string, over bool) {
	if exosOver[m.Mnemonic] {
		return "", true
	}
	if e := exosEvents[m.Mnemonic]; e != "" {
		return e, false
	}
	switch m.Mnemonic {
	case "ELRP.Report.Message": // the switch has its own test packets back: "3 transmitted, 1 received"
		if v := reELRP.FindStringSubmatch(m.Message); v != nil && strings.Trim(v[1], "0") != "" {
			return "loop", false
		}
		return "none", false
	case "ospf.neighbor.ChgState": // the states on the way up are also logged
		switch v := reEXOSOSPF.FindStringSubmatch(m.Message); {
		case v != nil && v[1] == "DOWN":
			return "ospf_down", false
		case v != nil && v[1] == "FULL":
			return "ospf_up", false
		}
		return "none", false
	case "DM.SensorAlarmDtect": // "Port 1:1 RxPower=low alarm Value=-30.1."
		if strings.Contains(m.Message, "=normal") {
			return "", true
		}
		return "optic_alarm", false
	}
	return "", false
}
