package syslog

import (
	"regexp"
	"slices"
	"strings"
)

var (
	linkKinds = set("bgp", "ospf", "isis", "bfd", "ldp", "vpn")
	partKinds = map[string]string{"power_fail": "power", "fan_fail": "fan", "temp_high": "temperature", "ups_battery": "ups", "cpu_high": "cpu", "mem_high": "memory"}

	reBalanced = regexp.MustCompile(`(?i)\b(?:member|virtual|for pool) (/[\w./:%-]+)`) // F5
	reFarEnd   = newRe(`\bsess\[[^/\]]*/|\bremote(?: address)?:|\bpeeraddress=|\bpeerldpid=|\bdestination address is|\btunnel to\b|\bsession\b`)
	reLinkName = newRe(`\btunnel "?([a-z0-9][\w.:/-]*)|\blsp ([^ ]+)`)
)

// Object names the thing this log is about when a device has several of its kind: a neighbour, a tunnel, a power supply,
// an address, a port. Rules that count by it keep one fault of a device from covering another. It is empty when the log
// does not name one.
func (m *Message) Object() string {
	low := strings.ToLower(head(m.Message, classifyMax))
	for _, e := range m.Events {
		if kind, _, _ := strings.Cut(e, "_"); linkKinds[kind] {
			return m.link(kind, low)
		}
	}
	for _, e := range m.Events {
		if partKinds[e] != "" {
			name := parts(partKinds[e], low)
			if name == partKinds[e] && m.Fields["interface"] != "" { // an optical module
				name += " " + m.Fields["interface"]
			}
			return name
		}
		if e == "arp_conflict" {
			return firstAddress(low)
		}
	}
	if v := reBalanced.FindStringSubmatch(m.Message); v != nil && m.Vendor == "f5" {
		return v[1]
	}
	if v := m.Fields["vpntunnel"]; v != "" {
		return v
	}
	if v := m.neighbor(); v != "" {
		return v
	}
	if reBGP.MatchString(strings.ToLower(m.Module + " " + m.Mnemonic)) {
		return firstAddress(low)
	}
	if v := m.Fields["interface"]; v != "" {
		return v
	}
	if v := m.Fields["subject"]; v != "" && m.Vendor == "nokia" { // "Card 1"
		return v
	}
	return parts("", low)
}

// link names the neighbour or the tunnel in a log of a routing protocol or a VPN.
func (m *Message) link(kind, low string) string {
	port := m.Fields["interface"]
	if v := m.Fields["vpntunnel"]; v != "" {
		return v
	}
	if kind == "vpn" && strings.HasPrefix(strings.ToLower(port), "tunnel") {
		return port
	}
	if v := m.neighbor(); v != "" {
		return v
	}
	if v := firstName(reISISName, low); v != "" && kind == "isis" {
		return v
	}
	if at := reFarEnd.FindStringIndex(low); at != nil {
		if v := firstAddress(low[at[1]:]); v != "" {
			return v
		}
	}
	if v := firstName(reLinkName, low); v != "" {
		return v
	}
	if v := firstAddress(low); v != "" {
		return v
	}
	return port
}

var (
	// rePart finds the parts of a device with their numbers: "Power supply 2", "PSU2", "Fan-1", "Fan 3/1", "slot 1 sensor 2".
	rePart = regexp.MustCompile(`(?:\b|_|sys|cpu|psu)(power(?:[ -]?(?:supply|module|unit))?|psu|pwr|rps|fan(?:[ -]?(?:tray|module|unit))?|sensor|slot|module|chassis|switch|unit|board|tray|bay|device|member|cpu|drive|disk|sib|fpc|pic|mic|pem|scb)` +
		`(?:[ #=_-]{0,2}(0x[0-9a-f]{1,4}|\d{1,3}(?:/\d{1,3}){0,3})\b| ([a-d])\b)`)
	reKernelCPU = regexp.MustCompile(`^\s*cpu\d+: `) // which processor noticed it, not which one it is about
)

// parts names a part of the device from all that the log says of where it is. It starts with the kind of the fault when
// no part of that kind has a number: "power 2", "power 2 fan 1", "temperature slot 1 sensor 2", "fan".
func parts(kind, low string) string {
	low = reKernelCPU.ReplaceAllString(low, "")
	var out []string
	named := kind == ""
	for _, at := range rePart.FindAllStringSubmatchIndex(low, 8) {
		if end := at[1]; end < len(low) && low[end] == '%' || len(out) == 4 {
			continue // cpu 95%
		}
		word := low[at[2]:at[3]]
		switch {
		case strings.HasPrefix(word, "power"), word == "psu", word == "pwr", word == "rps":
			word = "power"
		case strings.HasPrefix(word, "fan"):
			word = "fan"
		}
		number := max(at[4], at[6])
		if part := word + " " + low[number:at[1]]; !slices.Contains(out, part) {
			out = append(out, part)
			named = named || word == kind
		}
	}
	if !named {
		out = append([]string{kind}, out...)
	}
	return strings.Join(out, " ")
}
