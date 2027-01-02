package syslog

import (
	"regexp"
	"strings"
	"time"
)

var (
	// Log Exporter of Check Point, in its format "syslog". Some versions write the date and the time as two words:
	// 1 2018-03-21 17:25:25 MDS-72 CheckPoint 13752 - [action:"Update"; flags:"150784"; ifdir:"inbound"; ...]
	reCheckPoint     = regexp.MustCompile(`(?s)^(?:1 )?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?)(Z|[+-]\d\d:?\d\d)? (\S+) CheckPoint \S+ \S+ \[(.*)\]\s*$`)
	reCheckPointItem = regexp.MustCompile(`(?:^|; ?)([A-Za-z_]\w*):"((?:[^"\\]|\\.)*)"`)
	reCheckPointSIC  = regexp.MustCompile(`(?i)^CN=([^,]+)`)
	// The kernel of a gateway: "kernel: [fw4_1];CLUS-110305-1: State change: ACTIVE -> DOWN | Reason: Interface eth5 is down (...)".
	// Of the six digits the first is 1 for this member and 2 for another; after them is the member, by number or name.
	reCheckPointKernel = regexp.MustCompile(`(?s)^(?:kernel: ?)?\[fw\d+_\d+\];(?:(CLUS-\d{6})-([\w.-]+): )?(.*)$`)
)

// checkPointHeader reads the header of Log Exporter, and returns the items in the brackets.
func (m *Message) checkPointHeader(rest string) (items string, ok bool) {
	v := submatchIf(strings.Contains(rest, " CheckPoint "), reCheckPoint, rest)
	if v == nil {
		return "", false
	}
	when := strings.Replace(v[1], " ", "T", 1)
	if t, err := time.Parse(time.RFC3339Nano, when+fixTZ(v[2])); err == nil {
		m.Time = t
	} else if t, err := time.ParseInLocation("2006-01-02T15:04:05.999999999", when, time.Local); err == nil {
		m.Time = t
	}
	m.Vendor, m.Module, m.Host, m.Known = "checkpoint", "CheckPoint", v[3], true
	return v[4], true
}

// checkPoint recognizes a log of Check Point, and returns the text of it.
func (m *Message) checkPoint(rest string) (text string, ok bool) {
	if m.Vendor == "checkpoint" { // its header said so
		for _, v := range reCheckPointItem.FindAllStringSubmatch(rest, -1) {
			m.addField(v[1], v[2])
		}
		// The server that exports the logs is in the header, the gateway that wrote this one in its certificate name:
		// originsicname:"CN=fw01,O=security.example.org"
		if v := reCheckPointSIC.FindStringSubmatch(m.Fields["originsicname"]); v != nil {
			m.Host = v[1]
		}
		if v := m.Fields["product"]; v != "" {
			m.Module = v
		}
		if v := m.Fields["src"]; v != "" {
			m.addField("src_ip", v)
		}
		if v := m.Fields["cluster_info"]; v != "" {
			m.Module = "ClusterXL"
			if f := reClusterPort.FindStringSubmatch(v); f != nil { // "interface eth1 of member 1 (192.0.2.1) is down (receive up, transmit down)"
				m.addField("interface", f[1])
				m.addField("state", strings.ToLower(f[2]))
			}
			return v, true
		}
		return rest, true
	}
	if items, ok := m.checkPointHeader(rest); ok { // behind the header of a syslog server that passed it on
		return m.checkPoint(items)
	}
	v := submatchIf(strings.Contains(rest, "[fw"), reCheckPointKernel, rest)
	if v == nil {
		return "", false
	}
	m.Vendor, m.Module, m.Known = "checkpoint", "fw", true
	if v[1] != "" {
		m.Module, m.Mnemonic = "ClusterXL", v[1]
		m.addField("member", v[2])
	}
	return v[3], true
}

var (
	reClusterMove   = regexp.MustCompile(`(?i)\b(?:state change: |state )([a-z]+)(!|\(!\))? -> +([a-z]+)(!|\(!\))?`)
	reClusterMember = regexp.MustCompile(`(?i)\bmember \S+ \([^)]*\) is (active|down)\b`)
	reClusterPort   = regexp.MustCompile(`(?i)\binterface (\S+) of member \S+ \([^)]*\) is (up|down)\b`)
	reClusterDevice = regexp.MustCompile(`(?i) on member \S+ \([^)]*\) (detected a problem|status ok)\b`)
)

// checkPointEvent tells which event a log of Check Point stands for, and whether it says that a trouble is over.
func (m *Message) checkPointEvent() (event string, over bool) {
	text := head(m.Message, classifyMax)
	if m.Module == "ClusterXL" {
		return clusterEvent(text)
	}
	if m.Fields["protection_name"] != "" || m.Fields["attack"] != "" {
		return "ids_attack", false
	}
	return "", false
}

// clusterEvent reads a log of ClusterXL. Its reason names a port or a process, and that is not the news: "State change:
// ACTIVE -> DOWN | Reason: Interface eth5 is down (Cluster Control Protocol packets are not received)".
func clusterEvent(text string) (event string, over bool) {
	if strings.HasPrefix(text, "Failover ") {
		return "ha_switch", false
	}
	if v := reClusterMove.FindStringSubmatch(text); v != nil {
		from, to := strings.ToUpper(v[1]), strings.ToUpper(v[3])
		switch { // ACTIVE! and ACTIVE(!) is a member that works with a trouble
		case to == "DOWN" || to == "LOST" || to == "ACTIVE" && v[4] != "":
			return "ha_switch", false
		case from == "DOWN" || from == "LOST" || from == "ACTIVE" && v[2] != "":
			return "", true
		case to == "ACTIVE":
			return "ha_switch", false
		}
		return "none", false
	}
	if v := reClusterPort.FindStringSubmatch(text); v != nil {
		if strings.EqualFold(v[2], "up") {
			return "port_up", false
		}
		return "port_down", false
	}
	if reClusterMember.MatchString(text) {
		return "ha_switch", false
	}
	if v := reClusterDevice.FindStringSubmatch(text); v != nil {
		if strings.EqualFold(v[1], "status ok") {
			return "", true
		}
		return "ha_switch", false
	}
	switch { // "Starting CUL mode because CPU-00 usage (81%) on the local member increased above the ..."
	case strings.HasPrefix(text, "Starting CUL mode"):
		return "cpu_high", false
	case strings.HasPrefix(text, "Stopping CUL mode"):
		return "", true
	}
	return "none", false
}
