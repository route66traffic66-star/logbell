package syslog

import (
	"regexp"
	"strings"
)

// Cumulus Linux, the system of NVIDIA switches, is a Debian whose logs look like those of any server. These programs are
// its own: smond watches the sensors, switchd drives the switch chip, clagd is MLAG, ptmd checks the cabling and runs BFD.
var cumulusPrograms = set("smond", "switchd", "clagd", "ptmd")

var (
	// smond writes its whole path and no number: "/usr/sbin/smond : : PSU2Fan1(PSU2 Fan): state changed from UNKNOWN to BAD".
	reSmond = regexp.MustCompile(`(?s)^(?:/usr/sbin/)?smond : : (.*)$`)
	// What mstpd, the spanning tree of Linux, says only on these switches.
	reCumulusSTP = regexp.MustCompile(`^(?:one_clag_cmd|clag_[a-z_]+|MSTP_(?:IN|OUT)_[a-z_]+): |\bBridge assurance `)
)

// cumulus recognizes a log of Cumulus Linux, and returns the text of it.
func (m *Message) cumulus(rest string) (text string, ok bool) {
	if v := submatchIf(strings.Contains(rest, "smond : : "), reSmond, rest); v != nil {
		m.Vendor, m.Module, m.Known = "nvidia", "smond", true
		return v[1], true
	}
	if cumulusPrograms[m.Module] || m.Module == "mstpd" && reCumulusSTP.MatchString(rest) {
		m.Vendor, m.Known = "nvidia", true
		return rest, true
	}
	return "", false
}

// smondFault begins the condition for a sensor that Cumulus Linux reports as bad. The state may also be ABSENT, LOW, HIGH
// or CRITICAL.
const smondFault = `state changed from [a-z]+ to (bad|absent|low|high|critical|lcritical)\b`
