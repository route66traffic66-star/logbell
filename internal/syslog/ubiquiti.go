package syslog

import (
	"regexp"
	"strings"
)

// The UniFi console of Ubiquiti writes CEF, with fields of its own that begin with UNIFI:
//
//	CEF:0|Ubiquiti|UniFi Network|9.3.33|544|Admin Accessed UniFi Network|1|UNIFIcategory=System UNIFIhost=Office UDM Pro UNIFIadmin=Craig src=105.5.138.59 msg=Craig accessed UniFi Network using the web. ...
//
// The values have spaces and no quotes, so one ends where the next name begins.
var reCEFKey = regexp.MustCompile(`(?:^| )([A-Za-z][A-Za-z0-9_]*)=`)

// uniFi recognizes a log of a UniFi console, and returns the text of it.
func (m *Message) uniFi(rest string) (text string, ok bool) {
	log, ok := cef(rest)
	if !ok || !strings.EqualFold(log.vendor, "Ubiquiti") {
		return "", false
	}
	m.Vendor, m.Module, m.Mnemonic, m.Severity, m.Known = "ubiquiti", log.product, log.name, log.severity, true
	keys := reCEFKey.FindAllStringSubmatchIndex(log.extension, -1)
	for i, at := range keys {
		end := len(log.extension)
		if i+1 < len(keys) {
			end = keys[i+1][0]
		}
		m.addField(log.extension[at[2]:at[3]], strings.ReplaceAll(strings.TrimSpace(log.extension[at[1]:end]), `\=`, "="))
	}
	for _, k := range []string{"UNIFIdeviceName", "UNIFIhost"} { // the switch or access point that it is about, or else the console
		if v := m.Fields[k]; v != "" {
			m.Host = v
			break
		}
	}
	if v := m.Fields["src"]; v != "" {
		m.addField("src_ip", v)
	}
	if v := m.Fields["UNIFIadmin"]; v != "" {
		m.addField("user", v)
	}
	if v := m.Fields["UNIFIdevicePort"]; v != "" {
		m.addField("interface", v)
	}
	if v := m.Fields["msg"]; v != "" {
		return v, true
	}
	return log.name, true
}

// uniFiEvents is which event the name of a log stands for.
var uniFiEvents = map[string]string{
	"insufficient poe output": "poe_fault", "poe availability exceeded": "poe_fault", "ap underpowered": "poe_fault",
	"threat detected and blocked": "ids_attack", "honeypot triggered": "ids_attack",
	"wan failover":              "ha_switch",
	"admin made config changes": "config_change", "admin accessed unifi network": "login_ok",
	"blocked by firewall": "none", "high latency detected": "none", "packet loss detected": "none", "device adopted": "none", // what a policy blocked, a line that is slow
}

// uniFiEvent tells which event the name of a log stands for.
func (m *Message) uniFiEvent() (event string, over bool) {
	name := strings.ToLower(m.Mnemonic)
	if strings.Contains(name, "client ") { // clients come and go: "WiFi Client Disconnected"
		return "none", false
	}
	return uniFiEvents[name], false
}
