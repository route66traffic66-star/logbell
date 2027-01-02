package syslog

import (
	"net/netip"
	"strings"
	"unicode"
)

// A fault is something that goes down and comes back: a port, a routing neighbour. Its identifier names the
// device and the object, so that the log saying it is back finds the incident that said it was gone.

// PortFault identifies a port of a device.
func PortFault(source, host, iface string) string {
	return source + "|" + strings.ToLower(host) + " port " + CanonInterface(iface)
}

// Down lists the faults this log reports. It is empty when the log does not name what went down.
func (m *Message) Down() []string { return m.faults("_down") }

// Up lists the faults this log reports as over.
func (m *Message) Up() []string { return m.faults("_up") }

func (m *Message) faults(suffix string) []string {
	var out []string
	for _, e := range m.Events {
		kind, ok := strings.CutSuffix(e, suffix)
		if !ok {
			continue
		}
		switch kind {
		case "port":
			if v := m.Fields["interface"]; v != "" {
				out = append(out, PortFault(m.Source, m.Host, v))
			}
		case "bgp", "ospf", "isis":
			nbr := m.neighbor()
			if nbr == "" && kind == "isis" { // it runs without addresses
				nbr = firstName(reISISName, strings.ToLower(head(m.Message, classifyMax)))
			}
			if nbr != "" {
				out = append(out, m.Source+"|"+strings.ToLower(m.Host)+" "+kind+" "+nbr)
			}
		}
	}
	return out
}

var (
	reNeighbor = newRe(`\b(?:neighbou?r|nbr|ngb|peer|adjacency)`)
	// where a log names both ends, or the neighbour without a word for it: MikroTik, H3C "BGP.vpn1: 10.0.0.2 state has changed",
	// and FastIron "nbr state changed, rid 10.0.0.1, nbr addr 10.0.0.2"
	reNeighborAt = newRe(`\br_addr:|\bbgp\.[^ ]*?:|\bnbr addr `)
)

// neighbor returns the first address named after a word for neighbour, in canonical form.
func (m *Message) neighbor() string {
	low := strings.ToLower(head(m.Message, classifyMax))
	at := reNeighborAt.FindStringIndex(low)
	if at == nil {
		at = reNeighbor.FindStringIndex(low)
	}
	if at == nil {
		return ""
	}
	return firstAddress(low[at[1]:])
}

var (
	// IS-IS names a neighbour by its system, not by an address
	reISISName = newRe(`\badjacency (?:down|up) ((?:[0-9a-f]{4}\.){2}[0-9a-f]{4})|\badjacency (?:to )?([a-z0-9][\w.-]*)|\bnbrsysid=([\w.-]+)|\badj l[12] ([a-z0-9][\w.-]*)`)
	notNames   = set("state", "was", "is", "has", "changed", "went", "with", "down", "up", "lost", "interface", "session", "to", "negotiation", "status", "link", "between", "on", "from")
)

// firstName returns the first group of re that matched a name and not a word of the sentence.
func firstName(re *Re, low string) string {
	for _, v := range re.FindAllStringSubmatch(low, 4) {
		for _, name := range v[1:] {
			if name = strings.TrimRight(name, ".:-"); name != "" && !notNames[name] {
				return name
			}
		}
	}
	return ""
}

// firstAddress returns the first IP address in a text, in canonical form.
func firstAddress(s string) string {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("=,;()[]{}<>\"'", r) }) {
		w, _, _ = strings.Cut(w, "%") // IPv6 zone
		w, _, _ = strings.Cut(w, "/") // length of the prefix
		if a, err := netip.ParseAddr(strings.TrimRight(w, ".:")); err == nil {
			return a.String()
		}
		if a, err := netip.ParseAddrPort(w); err == nil {
			return a.Addr().String()
		}
		if _, w, ok := strings.Cut(w, ":"); ok { // address:10.0.0.1
			if a, err := netip.ParseAddr(strings.TrimRight(w, ".:")); err == nil && a.Is4() {
				return a.String()
			}
		}
	}
	return ""
}

var ifacePrefix = map[string]string{
	"gigabitethernet": "gi", "gi": "gi", "ge": "gi", "gige": "gi",
	"tengigabitethernet": "te", "te": "te", "tengige": "te", "xgigabitethernet": "te", "xge": "te", "10ge": "te", "xe": "te",
	"twentyfivegige": "twe", "twe": "twe", "25ge": "twe",
	"fortygigabitethernet": "fo", "fortygige": "fo", "fo": "fo", "40ge": "fo",
	"hundredgigabitethernet": "hu", "hundredgige": "hu", "hu": "hu", "100ge": "hu",
	"fivegigabitethernet": "fi", "fi": "fi",
	"fiftygige": "50g", "50ge": "50g", "twohundredgige": "200g", "200ge": "200g", "fourhundredgige": "400g", "400ge": "400g", "eighthundredgige": "800g", "800ge": "800g",
	"fastethernet": "fa", "fa": "fa",
	"ethernet": "eth", "eth": "eth", "et": "eth",
	"port-channel": "agg", "po": "agg", "bundle-ether": "agg", "eth-trunk": "agg", "bridge-aggregation": "agg", "aggregateport": "agg", "ae": "agg",
	"vlanif": "vlan", "vlan-interface": "vlan", "vlan": "vlan", "vl": "vlan",
	"loopback": "lo", "lo": "lo",
}

// CanonInterface returns the canonical form of a port name: TenGigabitEthernet 0/1, Te0/1, and XGE0/1 all give "te0/1".
func CanonInterface(s string) string {
	s = strings.ToLower(strings.ReplaceAll(s, " ", ""))
	var prefix, rest string
	for _, p := range []string{"800ge", "400ge", "200ge", "100ge", "50ge", "40ge", "25ge", "10ge"} {
		if strings.HasPrefix(s, p) {
			prefix, rest = p, s[len(p):]
		}
	}
	if prefix == "" {
		i := strings.IndexFunc(s, unicode.IsDigit)
		if i <= 0 {
			return s
		}
		prefix, rest = strings.TrimRight(s[:i], "-_"), s[i:]
	}
	if c, ok := ifacePrefix[prefix]; ok {
		prefix = c
	}
	return prefix + rest
}
