package syslog

import (
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/route66traffic66-star/logbell/internal/rematch"
)

// Event is one entry in the event catalog: users tick it from a dropdown in a rule instead of writing their own regex.
type Event struct {
	ID       string `json:"id"`
	Group    string `json:"group"`
	Name     string `json:"name"`
	Hint     string `json:"hint,omitempty"`     // recognition notes
	Keywords string `json:"keywords,omitempty"` // actual matching keywords / rule basis, shown to the user as-is
	// Unverified marks an event checked only against lines we wrote, with no vendor sample or real device log yet.
	// Its logs are shown as the lightest entries until real logs confirm the pattern.
	Unverified bool `json:"unverified,omitempty"`
	match      func(*Message, *recognition) bool
}

// Group order is the display order on the web page.
var EventGroups = []string{"Network devices", "Routing protocols", "Security gateways / VPN / load balancing", "Device hardware and environment", "Security and configuration"}

// rx compiles an event regex. Logs are lowercased before matching (see classify), so patterns are lowercased too and need no (?i):
// Go case-insensitive matching folds every character and used to dominate parse time. Patterns must not use uppercase escapes such as \S \D \W.
//
// All of them are looked for in one pass over the text (see recognition); in tells whether this one was there.
func rx(p string) *Re {
	re := newRe(strings.ToLower(p))
	re.index = len(eventRes)
	eventRes = append(eventRes, re)
	return re
}

// eventRes is every regex made by rx, at its index.
var eventRes []*Re

// recognition is the text events are recognized in, and which event regexes match it.
type recognition struct {
	low    string // module + event name + body in lowercase, avoiding interference from time and hostname
	lowMsg string // the body alone
	hits   rematch.Hits
	event  string // what the number or the name of a log stands for, see ownEvent
	over   bool   // and whether it is one that says the trouble is over
}

var eventSet = sync.OnceValue(func() *rematch.Set {
	patterns := make([]string, len(eventRes))
	for i, re := range eventRes {
		patterns[i] = re.String()
	}
	set, err := rematch.New(patterns, 0)
	if err != nil { // cannot happen: each has compiled before, and tests see to it
		return nil
	}
	return set
})

func (m *Message) recognize() *recognition {
	r := &recognition{lowMsg: strings.ToLower(head(m.Message, classifyMax))}
	facility := m.Module
	if m.group != "" {
		facility += "-" + m.group // IOS XR names the protocol there: %ROUTING-OSPF-5-ADJCHG
	}
	r.low = strings.ToLower(facility+" "+m.Mnemonic+" ") + r.lowMsg
	if set := eventSet(); set != nil {
		r.hits = make(rematch.Hits, rematch.Words(set.Len()))
		set.Match(r.low, r.hits)
	}
	r.event, r.over = m.ownEvent()
	return r
}

// ownEvent tells which event a log stands for by the number or the name that its maker gave it, and whether it says that
// a trouble is over. "none" is a log whose text reads like a fault and that reports none. An empty event leaves it to the
// words of the text.
func (m *Message) ownEvent() (event string, over bool) {
	switch m.Vendor {
	case "fortinet":
		return m.fortiEvent()
	case "paloalto":
		return m.paloEvent()
	case "checkpoint":
		return m.checkPointEvent()
	case "f5":
		return m.f5Event()
	case "nokia":
		return m.nokiaEvent()
	case "dell":
		return m.dellEvent()
	case "extreme":
		return m.exosEvent()
	case "ruckus":
		return m.ruckusEvent()
	case "ubiquiti":
		return m.uniFiEvent()
	case "sophos":
		return m.sophosEvent()
	case "sonicwall":
		return m.sonicWallEvent()
	}
	return "", false
}

// has reports whether an event regex matches the text.
func (r *recognition) has(re *Re) bool {
	if r.hits == nil {
		return re.MatchString(r.low)
	}
	return r.hits.Has(re.index) && (eventSet().Exact(re.index) || re.MatchString(r.low))
}

// text matches one event regex.
func text(re *Re) func(*Message, *recognition) bool {
	return func(_ *Message, r *recognition) bool { return r.has(re) }
}

func textNot(re, not *Re) func(*Message, *recognition) bool {
	return func(_ *Message, r *recognition) bool { return r.has(re) && !r.has(not) }
}

// reTarget extracts the target state of a state transition: "from Established to Idle", "changed state to down", "has entered the DOWN state".
var reTarget = newRe(`nbrcurrentstate=([a-z0-9]+)|currentstate=([a-z0-9]+)|\bto (?:the )?\(?([a-z0-9]+)\)?|entered the ([a-z0-9]+) state|new state:? ?([a-z0-9]+)|(?:^| )state: ?([a-z0-9]+)$`)

// knownStates lists the neighbor states each protocol can show. Only these words count; e.g. peer in "connected to peer" is not a target state.
var knownStates = set("idle", "active", "connect", "opensent", "openconfirm", "established", "down", "up",
	"init", "initializing", "attempt", "2way", "exstart", "exchange", "loading", "full")

// target returns the first known state word. First, not last:
// trailing notes after a transition ("... to down, reason: changed to standby") must not change the direction.
func target(s string) string {
	for _, g := range reTarget.FindAllStringSubmatch(s, -1) {
		for _, x := range g[1:] {
			if knownStates[x] {
				return x
			}
		}
	}
	return ""
}

// proto classifies routing-protocol neighbor events: by target state when there is a transition, otherwise by keyword.
func proto(name *Re, downT, upT map[string]bool, downW, upW *Re, wantDown bool) func(*Message, *recognition) bool {
	return func(_ *Message, r *recognition) bool {
		if !r.has(name) {
			return false
		}
		if r.has(reNbrDownStrong) {
			return wantDown // "adjacency dropped, state was: Full" names the old state, not the new one
		}
		if t := target(r.lowMsg); downT[t] || upT[t] {
			return downT[t] == wantDown
		}
		if wantDown {
			return r.has(downW) && !r.has(upW)
		}
		return r.has(upW) && !r.has(downW)
	}
}

func set(w ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range w {
		m[x] = true
	}
	return m
}

var (
	reBGP              = rx(`\bbgpd?\b|BGP_|bgp_`) // the d is for the daemons of FRR
	reOSPF             = rx(`\bospf(v3|6)?d?\b|OSPF_|ospf_|OSPF-`)
	reISIS             = rx(`\bis-?is\b|\bisisd?\b|ISIS_|ISIS-`)
	bgpDownT, bgpUpT   = set("idle", "active", "connect", "down", "opensent", "openconfirm"), set("established", "up")
	ospfDownT, ospfUpT = set("down", "init", "attempt"), set("full")
	isisDownT, isisUpT = set("down", "init", "initializing"), set("up")
	reNbrDownW         = rx(`\bdown\b|\bidle\b|notification|reset|closed|hold.?timer|dead.?timer|lost|kill.?nbr|expired|teardown|adjacency dropped`)
	reNbrUpW           = rx(`\bup\b|\bestablished\b|\bfull\b`)
	reNbrDownStrong    = rx(`teardown|adjacency dropped|dead.?timer|hold.?timer`)
)

var (
	reLinkCtx = rx(`\b(link|line ?protocol|interface|port|physical|phy|lineproto|updown|link_state|if_?down|if_?up|SNMP_TRAP_LINK|carrier)\b`)
	// protocol neighbors and load-balancer backends have their own events, and a recorded command
	// ("display interface brief | include DOWN") is no event at all. Word boundaries matter: a port
	// description naming what the port carries ("bgp uplink to server room", "backend-vlan") is
	// still a port going down, and substrings used to kill those.
	reNotPort = rx(`\b(bgp|ospf|isis|is-is|vrrp|hsrp|ldp|bfd)( +[a-z0-9_-]+)? +(neighbor|nbr|peer|adjacency|session)\b|\b(server|backend) (is |was )?(down|unreachable|offline)\b|cmdrecord|shell_cmd|\bcommand(=| is )|^(hsrp_engine|vrrp-eng|vrrp[46]?|hrp|nhrp|ipsec|ldp) `) // at the end modules: "state changed to Master, event Master down timer expired", "HRP link changes to down"
	// A line about a neighbour often says on which port it was: "Nbr 10.0.0.1 on Gi0/1 from FULL to DOWN". Logs of the
	// modules that report ports are about the port all the same, whatever its description says.
	reNeighborLine = rx(`(\bbgp|\bospf|\bis-?is|\bldp|\bbfd|\bpim|\brsvp|\blldp).*\b(neighbou?r|nbr|ngb|peer|adjacency|adj)\b`)
	rePortModule   = rx(`^(link|lineproto|ifnet|ifmgr|ethport|eth_port_channel|pkt_infra|port|snmp_trap_link)\b`)
	// A bare "shutdown" next to a port is the administrator too; "no shutdown" is the opposite,
	// and a shutdown timer or shutdown in progress is the device, not a port.
	reAdminDown  = rx(`administratively down|admin(istrative)? ?down|shutdown by (admin|user)|(^|[^a-z0-9])shutdown([^a-z0-9]|$)`)
	reAdminWords = rx(`administratively down|admin(istrative)? ?down|shutdown by (admin|user)`)
	reNoShutdown = rx(`\bno shutdown\b|shutdown (timer|in progress|sequence)|violation shutdown`) // the last is what NX-OS port security did
	// Juniper "ifAdminStatus down(2)" and Huawei "AdminStatus=DOWN", unless a protection of the switch did it
	reAdminStatus = rx(`admin[ -]?status[ =:]*"?down`)
	reErrorDown   = rx(`err-?disabl|error[- ]disabled|error-?down`)
)

// shutByHand tells whether the administrator shut the port of a log that says it is down.
func shutByHand(r *recognition) bool {
	return r.has(reAdminDown) && !r.has(reNoShutdown) || r.has(reAdminStatus) && !r.has(reErrorDown)
}

var reLinkMonitorDie = rx(`link monitor status.*status="?die"?`)

var (
	reVPNDown = rx(`(ipsec|\bike\b|isakmp|\bgre\b|tunnel|\bvpn\b).*(\bdown\b|\blost\b|disconnect)|(ipsec|\bike\b|isakmp).*\bsa\b.*(delet|expir|terminat)|(ipsec|\bike\b|isakmp|ikev2).*negotiat.*(fail|abort|error)|negotiation aborted.*\bike\b`)
	// Logs that name a VPN beside the loss of the tunnel, or say it without "down" or "lost". Junos: "VPN hq from 192.0.2.2
	// is down. ... vpn name: hq". Huawei: "An IPSec tunnel is teared down. (... TunnelVpnName=default, ...)".
	reVPNKmd = rx(`\bkmd_vpn_down_alarm_user\b|\bipsec_tunnel_teared_down\b|^nhrp nhrp_hub_down |\bipsec link is faulty|no ipsec link is selected`)
	reVPNVrf = rx(`\bvpn vrf\b`) // Cisco names the routing table of a BGP neighbor this way: "neighbor 10.0.0.2 vpn vrf A Down"
	reVPNNot = rx(`\bup\b|establish|capwap|^switch-controller |vpn.?(name|instance)|failed to (create|configure|set|delete|enable|disable|add|apply|assign|modify)`)
)

var (
	reBFDDown   = rx(`\bbfdd?\b.*(down|admindown|fail|destroyed)`) // the second d is for the daemon of Junos
	reBFDToDown = rx(`\bbfd\b.*\bup(?: ?-+> ?| to )down\b|\bptm_bfd\.c[:0-9]* session [^ ]+ down to peer`)
	reUpWord    = rx(`\bup\b`)
)

// reRecovery recognizes "fault cleared" messages (cleared, recovered, resumed, returned to normal, ...).
// [^a-z0-9] on both sides instead of \b: underscores in vendor mnemonics (FAN_ALARM_CLEAR) are word characters, so \b would fail.
var reRecovery = rx(`(^|[^a-z0-9])(clear(ed)?|recover(s|ed|y|ing)?|resum(e|ed)|restor(e|ed|ation)|returned to normal|back to normal|no longer on battery|(back|return(ed|ing)?|transferred|switched) (on|to) (mains|utility|line) power)([^a-z0-9]|$)|alarm (is |was )?(removed|released)|deasserted|` +
	`(^|[ _])(fan|ps|ps_fan)_?ok\b|\bfex_online\b|[a-z]{5}resume\b|downrecover\b|\b(use|usage|utilization) no longer high\b|^smond .*state changed from [a-z]+ to ok\b|^[a-z0-9-]+ [a-z0-9_]+_normal |(loop|root) guard unblocking|bridge assurance unblocking|\bre-enabling (mac learn|learning in vlan)`) // NX-OS sends these with severity 2

// levelEvent marks events that only look at the syslog severity.
var levelEvent = set("emergency", "crit_or_above", "error_or_above")

// LevelEvent reports whether an event says nothing but how severe the device calls the log.
func LevelEvent(id string) bool { return levelEvent[id] }

// faultEvent marks "something went wrong" events; recovery messages must not trigger them again.
// The routing and tunnel downs belong here too: "neighbor recovered from down state" carries the
// word down, and used to ring bgp_down on the line that said it was back.
var faultEvent = set("port_down", "port_errdisable", "optic_alarm", "loop", "table_full", "arp_conflict",
	"fan_fail", "power_fail", "temp_high", "cpu_high", "mem_high", "ups_battery", "poe_fault",
	"a10_slb_down", "a10_vip_down", "ids_attack", "ddos_flood", "fw_session_full", "stack_split", "port_crc_error",
	"hw_fault", "port_flap", "buffer_drop", "chip_fault",
	"bgp_down", "ospf_down", "isis_down", "bfd_down", "ldp_down", "vpn_down",
	"sslvpn_limit", "sslvpn_auth_fail", "login_fail")

// stateEvent marks the events that say how a port, a neighbour or a pair of devices is now. Where the number or the name
// of a log tells its event, the words do not add one of these: "BGP peer session left established state" is no neighbour
// that came up, and "has received a bpdu and will be shutdown" is no port that an operator shut.
var stateEvent = set("port_up", "port_admin_down", "bgp_up", "ospf_up", "isis_up", "ha_switch")

// reRelayDenied: Postfix "Relay access denied" is relay rejection, not a login failure.
var reRelayDenied = rx(`relay access denied`)

// reNegated: "is not down", and "link down count 0", which is a number in a report.
var reNegated = rx(`\b(not|never|no longer) (in )?(down|up)\b|\b(down|up) (count|counter|total)\b`)

// reNotFan: "Fan 1 failure count 0", a number in a report that says nothing failed.
// And "the temperature exceeds the upper limit. This problem may be caused by ... fan failure", which is a guess.
var reNotFan = rx(`\b(fail|fault|error)[a-z]* (count|counter|total)[ :=]*0\b|caused by .*fan failure`)

func portState(want string) func(*Message, *recognition) bool {
	return func(m *Message, r *recognition) bool {
		if m.Fields["state"] != want {
			return false
		}
		if !r.has(reLinkCtx) && m.Fields["interface"] == "" {
			return false
		}
		if r.has(reNotPort) || r.has(reNeighborLine) && !r.has(rePortModule) {
			return false
		}
		if r.has(reNegated) {
			return false // not a state change
		}
		return want != "down" || !shutByHand(r)
	}
}

var (
	reRestart      = rx(`reboot|restart(ed|ing)? (the )?(system|device|switch)|cold ?start|warm ?start|system (is )?(starting|started|booted)|SYS-5-RESTART|^srm resetreason |\b(scu|sic) (in )?(slot \d+ )?(is )?reset\b`)
	reReload       = rx(`\breload(ed|ing)?\b`)
	reReloadDevice = rx(`\b(system|device|switch|router|firewall|chassis|appliance|stack) (is |was |will be |has been )?(now |being )?reload|\breload(ed|ing)? (of )?(the |this )?(entire |whole )?(system|device|switch|router|firewall|chassis|appliance|stack)\b|\breload (requested by|scheduled|reason)|scheduled reload`)
	reReloadConfig = rx(`reload(ed|ing)? (the )?(system|device)[ -](manager|config|wide|settings|units?|rules|services?|daemons?)`)
)

// ofServer tells whether the log was written by a program of a server, and not by a network device.
func (m *Message) ofServer() bool {
	switch m.Vendor {
	case "":
		return m.Module != ""
	case "json", "access", "nginx", "apache", "caddy", "traefik", "haproxy":
		return true
	}
	return false
}

// restarted recognizes a restart of the device. Network devices call that a reload, while the programs of a server
// reload their configuration all day, and a web server records what others ask for.
func restarted(m *Message, r *recognition) bool {
	if m.Fields["method"] != "" && m.Fields["path"] != "" {
		return false
	}
	return r.has(reRestart) || r.has(reReload) && (!m.ofServer() || r.has(reReloadDevice) && !r.has(reReloadConfig))
}

// mapsFault begins the condition in an alarm of Brocade MAPS: "Chassis, Condition=CHASSIS(BAD_PWR/NONE>=1), Current Value:...".
// MAPS-1004 is left out, because its severity is information.
const mapsFault = `maps-100[1-3] .*condition=[a-z0-9_ -]*`

// moduleFault are the events for the loss of a module of a chassis, in NX-OS and Junos. Their text says "module 3" or
// "FPC 1" and no word that is a fault by itself: "Module 3 not responding... resetting".
const moduleFault = `\bmod_(remove|pwrfail|fail|diag_fail|majorswfail|someports_failed|not_alive|all_pwrdn_nofm)\b|\bfex_offline(_with_reason)?\b|` +
	`\bchassisd_(power_check|fru_online_timeout|fru_unresponsive|master_cg_removed)\b`

// Catalog is the built-in event catalog, focused on network and security devices: switches, routers, firewalls, IDS/IPS, load balancers, VPNs.
var Catalog = []Event{
	// ---------- Network devices ----------
	{ID: "port_down", Group: "Network devices", Name: "Port down",
		Hint:     "Port or link state changed to down (administrative shutdown excluded)",
		Keywords: "Extracted state=down with link / line protocol / interface / port / link_state (BGP, OSPF, VRRP and administratively down excluded)",
		match: func(m *Message, r *recognition) bool {
			return portState("down")(m, r) || r.has(reLinkMonitorDie)
		}},
	{ID: "port_up", Group: "Network devices", Name: "Port up",
		Hint:     "Port or link state changed to up",
		Keywords: "Extracted state=up with link / line protocol / interface / port / link_state",
		match:    portState("up")},
	{ID: "port_admin_down", Group: "Network devices", Name: "Port shut down by administrator",
		Hint:     "administratively down / shutdown",
		Keywords: "administratively down / admin down / admin status down / shutdown (no shutdown and shutdown timer excluded)",
		match: func(m *Message, r *recognition) bool {
			if !shutByHand(r) {
				return false
			}
			// The admin phrases name a port by themselves; a bare "shutdown" needs one in sight,
			// or every "system shutdown" is a port shut by hand.
			return r.has(reAdminWords) || r.has(reAdminStatus) || r.has(reLinkCtx) || m.Fields["interface"] != ""
		}},
	{ID: "port_errdisable", Group: "Network devices", Name: "Port error-disabled (err-disable)",
		Hint:     "Port disabled by err-disable, port security, BPDU guard or similar",
		Keywords: "err-disable / errdisable / bpdu guard / psecure violation / port-security violation / loopback detect",
		match:    text(rx(`err-?disabl|errdisable|error[- ]disabled|error-?down|errordown|bpdu ?guard|psecure.?violation|port.?security.*violation|port_sec_[a-z_]*violation|faulted because of many link failures|loopback.?detect.*(shut|block)`))},
	{ID: "port_flap", Group: "Network devices", Name: "Port flapping",
		Hint:     "Port goes up and down repeatedly (link flapping)",
		Keywords: "link flap / flapping detected on interface",
		match:    text(rx(`link.?flap|flapping (was )?detected on|transient_down|briefly went down [0-9]+ times|` + mapsFault + `\(state_chg/`))},
	{ID: "port_speed_change", Group: "Network devices", Name: "Port speed or duplex change",
		Hint:     "Speed or duplex negotiation changed or mismatched",
		Keywords: "duplex mismatch / duplex changed/half / speed changed/negotiate/degrade",
		match:    text(rx(`duplex mismatch|duplex.*(changed|half)|speed.*(changed|negotiat|degrad)`))},
	{ID: "port_crc_error", Group: "Network devices", Name: "Port frame or CRC errors",
		Hint:     "Physical link frame errors and CRC/FCS check failures",
		Keywords: "crc / fcs / input errors / output errors / symbol error / frame error",
		match:    text(rx(`(crc|fcs|input errors|output errors|symbol error|frame error).*(exceed|high|threshold|rising)|(\bcrc\b|\bfcs\b) errors? [1-9]|pre-fec ber threshold|` + mapsFault + `\((crc|itw)/`))},
	{ID: "optic_alarm", Group: "Network devices", Name: "Optical module fault",
		Hint:     "Optical power too high or low, module removed, DDM alarm",
		Keywords: "(transceiver|sfp|qsfp|optical|rx power|tx power|ddm|dom) + (low|high|alarm|warn|incompatible|absent)",
		match:    text(rx(`(transceiver|sfp|qsfp|optical|optic|\brx ?power|\btx ?power|ddm|dom\b).*(low|high|alarm|warn|remov|abnormal|fault|invalid|unsupported|not.?compatible|incompatible|not.?supported|not qualified|disabled|absent|i/o fail)|unsupported (transceiver|sfp|qsfp|optic)|\brx loss of signal|sfp validation failure|\bsat_dom_sensor_alarm\b|optical module.*(exception|failed partially|plugged out)|` + mapsFault + `\((rxp|txp)(/none)?[<>]`))},
	{ID: "stp_change", Group: "Network devices", Name: "Spanning tree topology change",
		Hint:     "STP / MSTP / RSTP topology or root bridge change",
		Keywords: "spanning-tree / stp / mstp / rstp / tcn / topology change / root bridge change",
		match:    text(rx(`(spanning.?tree|\bstp\b|\bmstp\b|\brstp\b|\bmstp?\b|tcn\b|topology.?change|root.?(bridge|port).*(change|new))`))},
	{ID: "loop", Group: "Network devices", Name: "Loop, broadcast storm or MAC flapping",
		Hint:     "loop detect, MAC flapping, storm control",
		Keywords: "loop detect / host is flapping / mac flap / mac move / storm / excessive broadcast",
		// Cisco says in the same words that the loop is over: "Loop guard unblocking port". Huawei does so for a storm:
		// "STORMCTRL_BC_UNBLOCK(l)[1]:Broadcast packets are unblocked at interface ...".
		match: textNot(rx(`loop.?(detect|protect|guard)|loop.?back.?detected|loopback exists|loops? (was|were) detected|mac.?(address)?.?(flap|move)|macflap|host .* is flapping|storm|excessive broadcast`),
			rx(`unblocking|\bunblocked\b|is normal for storm`))},
	{ID: "stack_split", Group: "Network devices", Name: "Stack or MLAG member offline or split",
		Hint:     "Stack, IRF, VSS or MLAG member fault or dual-active split",
		Keywords: "(stack|irf|vss|mlag|m-lag|css) + (split|down|offline|leave|fail)",
		match: textNot(rx(`(stack|vss|mlag|m-lag|mc-?lag|css).*(split|down|offline|leave|fail|error)|irf.*(split|offline|leave)|multi-active|dual-primary|mad.?detect|irf port.*(link error|cannot be stacked)|vccpd_protocol_adjdown|virtual chassis adjacency down|^fsp (stack_standalone|nbr_lost|spdu_lost|lost_identify) |clag state: down|^clagd .*is no longer dual connected`),
			rx(`insufficient|resources? not enough`))}, // "failed to add the MAC address ... insufficient hardware resources" is a resource shortage
	{ID: "ha_switch", Group: "Network devices", Name: "Active/standby switchover (VRRP / HSRP / HA)",
		Hint:     "VRRP, HSRP, firewall or load balancer HA state change",
		Keywords: "(vrrp|hsrp|glbp|ha|failover|redundancy|stack) + (master|backup|active|standby|switch|failover)",
		// HA is also the category of the watchdog and the event manager of IOS XR: "%HA-HA_WD-4-MEMORY_ALARM : ... Previous state: Normal"
		match: textNot(rx(`(vrrp|hsrp|\bglbp\b|\bha\b|failover|redundan|stack).*(master|backup|active|standby|state|switch|failover|change)|hrp.*core state changed|^hrp hw(hrpdeviceid|clusterlinkdown|hrpmanualswitch)_active |\bmpu slot \d+ changes to (master|slave)|^ip-standby info_statechange `), rx(`^ha-ha_(wd|em|eem)\b`))},
	{ID: "arp_conflict", Group: "Network devices", Name: "IP address conflict",
		Hint:     "duplicate address / IP conflict",
		Keywords: "duplicate ip / duplicate address / ip conflict / address conflict / dupaddr",
		match:    text(rx(`duplicate (ip|address)|ip.?(address)?.?conflict|address conflict|dupaddr|dup_src_ip|ip address assigned by a dhcp server conflicted|gateway conflict|attacktype=gateway`))},
	{ID: "table_full", Group: "Network devices", Name: "Forwarding table full (ARP / MAC / route / TCAM)",
		Hint:     "ARP, MAC, FIB, routing table or TCAM hardware entries exhausted",
		Keywords: "(arp|mac|fib|route|routing|tcam|hardware) + (table|resource|entries) + (full|exhaust|exceed|limit)",
		match:    text(rx(`((^|[^a-z])(arp|fib|tcam)|(^|[^a-z])mac(addr|table|[^a-z]|$)|route|routing|hardware).*(table|resource|entries).*(full|exhaust|exceed|limit)|table full, dropping packet|resources? (are )?used up|free resource decreased to or below severe|capacity-\d-utilization_high|mac address table utilization is currently at|table reached its (configured )?capacity|tcam close to full|resource for .* is insufficient`))},
	{ID: "poe_fault", Group: "Network devices", Name: "PoE power fault",
		Hint:     "PoE overload or power supply failure",
		Keywords: "poe + (fault|fail|overload|denied|exceed|insufficient|error) / ilpower + (fault|deny|port_err|imax)",
		match:    text(rx(`\bpoe\b.*(fault|fail|over ?load|denied|exceed|insufficient|error|abnormal|absent)|ilpower.*(fault|den(?:y|ied)|port_err|imax|error)`))},

	// ---------- Routing protocols ----------
	{ID: "bgp_down", Group: "Routing protocols", Name: "BGP neighbor down",
		Hint:     "BGP neighbor changed to Idle / Active / Down, Notification received or Hold Timer expired",
		Keywords: "bgp + target state (idle/active/connect/down) or down/notification/reset/hold timer/expired",
		match:    proto(reBGP, bgpDownT, bgpUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "bgp_up", Group: "Routing protocols", Name: "BGP neighbor established",
		Hint:     "BGP neighbor changed to Established / Up",
		Keywords: "bgp + target state (established/up) or established/up",
		match:    proto(reBGP, bgpDownT, bgpUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "ospf_down", Group: "Routing protocols", Name: "OSPF neighbor down",
		Hint:     "OSPF neighbor changed to Down / Init or Dead Timer expired",
		Keywords: "ospf + target state (down/init/attempt) or down/dead timer/expired",
		match:    proto(reOSPF, ospfDownT, ospfUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "ospf_up", Group: "Routing protocols", Name: "OSPF neighbor established",
		Hint:     "OSPF neighbor reached Full",
		Keywords: "ospf + target state (full) or full/up",
		match:    proto(reOSPF, ospfDownT, ospfUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "isis_down", Group: "Routing protocols", Name: "IS-IS neighbor down",
		Hint:     "IS-IS adjacency changed to Down / Init",
		Keywords: "is-is / isis + target state (down/init/initializing) or down/lost/expired",
		match:    proto(reISIS, isisDownT, isisUpT, reNbrDownW, reNbrUpW, true)},
	{ID: "isis_up", Group: "Routing protocols", Name: "IS-IS neighbor established",
		Hint:     "IS-IS adjacency reached Up",
		Keywords: "is-is / isis + target state (up) or up",
		match:    proto(reISIS, isisDownT, isisUpT, reNbrDownW, reNbrUpW, false)},
	{ID: "bfd_down", Group: "Routing protocols", Name: "BFD session down",
		Hint:     "BFD detection timeout or session changed from UP to DOWN",
		Keywords: "bfd + (up->down / down / admindown / fail)",
		match: func(_ *Message, r *recognition) bool {
			if r.has(reBFDToDown) {
				return true // H3C: Sta: UP->DOWN, where up in the sentence is the pre-transition state
			}
			return r.has(reBFDDown) && !r.has(reUpWord)
		}},
	{ID: "ldp_down", Group: "Routing protocols", Name: "LDP / MPLS session down",
		Hint:     "LDP, MPLS or RSVP session or LSP down",
		Keywords: "(ldp|mpls|rsvp) + (down|lost|closed), up excluded",
		match:    textNot(rx(`(^|[^a-z0-9])(ldp|mpls|rsvp)([^a-z0-9]|$).*(down|lost|closed)|^ldp .*hold timer expired`), rx(`\bup\b`))},
	{ID: "vpn_down", Group: "Routing protocols", Name: "VPN / IPsec tunnel down",
		Hint:     "IPsec, GRE or IKE tunnel down",
		Keywords: "(ipsec|ike|isakmp|gre|tunnel|vpn) + (down|lost|disconnect) / IPsec or IKE SA deleted, expired or terminated / negotiation failed",
		// Only a tunnel or its security association going away counts. A bare "fail" or "delete" next to "vpn" is mostly
		// configuration (H3C SSLVPN "Failed to create shortcut", "Deleted URL item"), and "VPN name"/"VPN instance" is a routing table label.
		match: func(m *Message, r *recognition) bool {
			if m.Fields["action"] == "tunnel-down" {
				// Fortinet keeps the direction in the action field; the body is only the msg. It writes the same for an
				// SSL VPN user who logs off, which is no tunnel lost.
				return !strings.HasPrefix(m.Fields["tunneltype"], "ssl")
			}
			return r.has(reVPNKmd) || r.has(reVPNDown) && !r.has(reVPNNot) && !(r.has(reBGP) && r.has(reVPNVrf))
		}},

	// ---------- Security gateways / VPN / load balancing ----------
	{ID: "a10_slb_down", Group: "Security gateways / VPN / load balancing", Name: "Load balancer backend node down (A10 / SLB)",
		Hint:     "Real server or service group member failed health checks on A10 ACOS or another load balancer",
		Keywords: "(slb|a10|real server|service group|pool|member) + (down|disable|health check fail|unreachable)",
		match:    text(rx(`(slb|a10|real.?server|service.?group|backend.?server).*(down|disable|health.?check.*fail|unreachable)`))},
	{ID: "a10_vip_down", Group: "Security gateways / VPN / load balancing", Name: "Load balancer virtual service (VIP) unavailable",
		Hint:     "All backends of a virtual server are unavailable or the service is down",
		Keywords: "(virtual server|vip|vserver) + (down|unavailable|out of service)",
		match:    text(rx(`(virtual.?server|\bvip\b|\bvserver\b).*(down|unavailable|out of service)`))},
	{ID: "sslvpn_limit", Group: "Security gateways / VPN / load balancing", Name: "SSL VPN session or license limit reached",
		Hint:     "Online users or concurrent connections reached the licensed limit",
		Keywords: "(sslvpn|ssl vpn|anyconnect|sangfor) + (session|user|license|concurrent) + (limit|full|max|exceed|reach)",
		match:    text(rx(`(ssl.?vpn|sslvpn|anyconnect|sangfor).*(session|user|license|concurrent).*(limit|full|max|exceed|reach)`))},
	{ID: "sslvpn_auth_fail", Group: "Security gateways / VPN / load balancing", Name: "SSL VPN authentication or handshake failure",
		Hint:     "SSL VPN user authentication, certificate check or handshake failed",
		Keywords: "(sslvpn|ssl vpn|anyconnect) + (auth|login|cert|handshake) + (fail|error|denied|invalid|reject)",
		match:    text(rx(`(ssl.?vpn|sslvpn|anyconnect).*(auth|login|cert|handshake).*(fail|error|denied|invalid|reject)`))},
	{ID: "ids_attack", Group: "Security gateways / VPN / load balancing", Name: "IDS / IPS intrusion detected or blocked",
		Hint:     "IDS, IPS or WAF reports exploitation, injection, scanning or a blocked attack",
		Keywords: "(ids|ips|intrusion|waf|threat|exploit|sql injection|xss) + (alert|detect|block|drop|attack|critical|high)",
		// The short names count only as words of their own, or IPSG and IPsec would be intrusions; the letters allowed in
		// front are for host, network and wireless ones, such as the module WIPS of H3C.
		match: text(rx(`((^|[^a-z])([hnw]?(ids|ips)|waf)([^a-z]|$)|intrusion|threat|exploit|sql.?injection|xss|command.?injection|vulnerability).*(alert|detect|block|drop|attack|critical|high)|^atk atk_`))},
	{ID: "ddos_flood", Group: "Security gateways / VPN / load balancing", Name: "DDoS or flood attack and mitigation",
		Hint:     "SYN/UDP/HTTP flood detected, or blackhole or scrubbing triggered",
		Keywords: "(ddos|syn flood|udp flood|icmp flood|http flood|traffic clean|blackhole) + (attack|detect|trigger|mitigat)",
		match:    text(rx(`(ddos|syn.?flood|udp.?flood|icmp.?flood|http.?flood|traffic.?clean|blackhole).*(attack|detect|trigger|start|mitigat)|\b(user|source ip address) attack occurred|^sece (port_attack_occur|strack_deny) |\battack with a fixed source mac`))},
	{ID: "fw_session_full", Group: "Security gateways / VPN / load balancing", Name: "Firewall / NAT session table exceeded",
		Hint:     "Firewall, NAT pool or connection table full, causing packet loss",
		Keywords: "(firewall|nat|session|flow) + (table|pool|entries|limit) + (full|exhaust|exceed|drop)",
		match:    text(rx(`(firewall|(^|[^a-z])(cg|s|d)?nat(pool|[^a-z]|$)|session|(^|[^a-z])(net|traffic)?flow).*(table|pool|entries|limit).*(full|exhaust|exceed|drop)|session creation control started`))},

	// ---------- Device hardware and environment ----------
	{ID: "reboot", Group: "Device hardware and environment", Name: "Device restart",
		Hint:     "reload, reboot, cold or warm start, system restart",
		Keywords: "reload / reboot / restart system/device/switch / cold start / warm start / SYS-5-RESTART",
		match:    restarted},
	{ID: "cpu_high", Group: "Device hardware and environment", Name: "High CPU usage",
		Hint:     "CPU overload or a process holding the CPU (CPUHOG)",
		Keywords: "cpuhog / cpurisingthreshold / cpu usage alarm / (cpu|processor) + (high|exceed|threshold|overload|rising|busy)",
		match:    text(rx(`cpuhog|cpu.?hog|hogging cpu|cpurisingthreshold|high cpu use:|cpu usage is in (minor|major|severe|critical) alarm|(\bcpu\b|processor).*(high|exceed|threshold|overload|rising|busy)|` + mapsFault + `\(cpu(/none)?>`))},
	{ID: "mem_high", Group: "Device hardware and environment", Name: "High memory usage",
		Hint:     "Low free memory, usage above threshold or allocation failure",
		Keywords: "(memory|mem) + (high|exceed|threshold|low|insufficient|exhaust|fail alloc) / malloc fail",
		match:    text(rx(`(\bmemory\b|\bmem\b).*(high|exceed|threshold|low|insufficient|exhaust|fail.*alloc|alert|usage [0-9]+%)|low_mem|high memory use:|insufficient.*memory|malloc ?fail|pam detected significant memory increase|` + mapsFault + `\(memory_usage(_state)?(/none)?(>|==(critical|warning))`))},
	{ID: "temp_high", Group: "Device hardware and environment", Name: "High temperature",
		Hint:     "Board or chassis temperature above the alarm threshold",
		Keywords: "(temperature|temp|thermal) + (abnormal|high|exceed|critical|over|warn|alarm|shutdown)",
		match:    text(rx(`(temperature|\btemp\b|thermal|tempsensor|overheat).*(abnormal|high|exceed|critical|over|warn|alarm|shutdown)|temperature.* above\b|above its critical threshold|temperature check bit set|temperature is too hot|^smond .*temp\d+\(.*` + smondFault + `|` + mapsFault + `\((bad_temp|(system_)?temp(/none)?(>|==[a-z_]*out_of_range))`))},
	{ID: "fan_fail", Group: "Device hardware and environment", Name: "Fan failure",
		Hint:     "Fan stopped, abnormal speed or removed",
		Keywords: "fan + (fail|fault|abnormal|anomaly|absent|remov|stop|speed low|error)",
		match:    textNot(rx(`(^|[^a-z]|sys|cpu|psu|case|chassis)fan[0-9]*\b.*(fail|fault|abnormal|anomaly|absent|remov|stop|speed.*low|error|not rotating|not accessible)|fan_fail|fanfailed|fault occurs in the fan|insufficient number of working fans|\bfan[0-9/]* is (not present|unresponsive)|^smond .*fan\d+\(.*`+smondFault+`|\bfan\b.*(pulled|plugged) out|\bfan ?tray alarm\b|`+mapsFault+`\((bad_fan|fan_state(/none)?==faulty)`), reNotFan)},
	{ID: "power_fail", Group: "Device hardware and environment", Name: "Power supply failure",
		Hint:     "Power module lost, failed or redundancy lost",
		Keywords: "dying gasp / power failure / PS_FAIL / (power supply|psu|pwr|power module) + (fail|fault|absent|lost)",
		match:    text(rx(`dying ?gasp|power failure|(power ?supply|\bpsu\b|\bpwr\b|\bpower\b.*module|\bpower \d+\b).*(fail|invalid|fault|abnormal|absent|remov|lost|off|redundan.*lost|error)|PS_FAIL|pem_input_bad|input .*failure for power supply|power supply.*(pulled out|no input voltage)|power ?supply.*(not connected|reports problem|not accessible)|removal of (the )?(last )?power supply|\bpwr_exceeded_shutdown\b|shutdown by progressive power-mgmt|circuit breaker tripped|power supply [^ ]+ (is unresponsive|voltage is out of range)|^smond +psu\d+\(.*` + smondFault + `|` + mapsFault + `\((bad_pwr|ps_state(/none)?==faulty)`))},
	{ID: "hw_fault", Group: "Device hardware and environment", Name: "Board or hardware fault",
		Hint:     "Board, subcard or supervisor fault, voltage alarm, hardware removed or incompatible software version",
		Keywords: "(board|subcard|card|chassis|slot|mpu) + (fault|fatal|failed|removed|alarm occurred) / voltage alarm / version incompatible",
		// Configuration failures carry a "-Slot=2;" header or name a slot too ("Failed to enable local proxy ARP"); they are not hardware faults.
		match: textNot(rx(`(board|subcard|sub-card|\bcard\b|chassis|\bslot\b|\bmpu\b|cf card).*(fault|fatal|alarm occurred|\bremoved\b|failed\b|incompatible)|voltage.*(alarm|exceed|abnormal|fell below)|power monitor unit.*(fail|absent)|chip test failed|previously crashed|system crashed|above normal hardware errors|standby cp is not healthy|failed to (read|write) (nor |nand )?flash|bad block ratio .*exceeded|\bi2c is abnormal|\bphy of .*(faulty|abnormal)|\bnode_state_change .*state: ?(bringdown|not-present|unpowered)\b|\binreset_alarm\b|^devm hw(portfail|cmuinvalid|alllpusfufail)_active |`+
			moduleFault+`|`+mapsFault+`\((faulty_blade|down_core|wwn_down|blade_state(/none)?==faulty)`),
			rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue)|insufficient|resources? not enough|kernel event`))},
	{ID: "chip_fault", Group: "Device hardware and environment", Name: "Forwarding chip fault (unverified on hardware)", Unverified: true,
		Hint:     "Forwarding chip, ASIC, NP, PFE or SerDes fault, parity or ECC error. Vendor manuals give no sample, so the rule follows common wording; matches are shown as minor until real device logs confirm it",
		Keywords: "(chip|asic|np|pfe|forwarding engine|packet processor|serdes) + (fail|fault|error|abnormal|not respond|hang|stuck|dead) / parity error / ecc error",
		match: textNot(rx(`(\bchip|\basic|\bnp\b|\bpfe\b|forwarding engine|packet processor|serdes).*(fail|fault|error|abnormal|not respond|hang|stuck|dead)|parity error|\becc\b.*error`),
			rx(`failed to (configure|enable|disable|add|delete|create|set|apply|assign|modify|issue)|insufficient|resources? not enough|chip test failed|temperature`))},
	{ID: "buffer_drop", Group: "Device hardware and environment", Name: "Buffer shortage or buffer drops",
		Hint:     "Forwarding buffer congested or exhausted, or packet buffer (MBUF) allocation failed or corrupted",
		Keywords: "ingress/egress buffer + drop/discard / buffer congestion / buffer (full|exhaust|insufficient) / mbuf + (fail|insufficient|repeated release|step on memory)",
		match: text(rx(`(ingress|egress|packet|forwarding|board|chip|port|queue) buffer.*(drop|discard|full|exhaust|insufficient|overflow)|dropped in the (ingress|egress) buffer|buffer congestion occur|congestion occurs on queue|congestion drops|` +
			`\bmbuf\b.*(fail|insufficient|repeated release|step on memory)`))},
	{ID: "ups_battery", Group: "Device hardware and environment", Name: "UPS on battery or battery fault",
		Hint:     "Mains power lost and running on battery, or battery low",
		Keywords: "(ups|battery) + (on battery|battery power|low|depleted|replace|discharg|bypass|fail)",
		match:    text(rx(`(ups|battery).*(on battery|battery power|low|depleted|replace|discharg|bypass|fail)`))},

	// ---------- Security and configuration ----------
	{ID: "login_fail", Group: "Security and configuration", Name: "Login failure",
		Hint:     "Authentication failure or wrong password",
		Keywords: "login fail / incorrect password / failed login / authentication fail / failed password / invalid user / access denied",
		match:    textNot(rx(`login.?fail|incorrect password|failed (to )?log ?in|failed authentication|failed to authenticate|authorization failed|multiple login failures|authentication fail|auth(entication)? failure|failed password|invalid (user|password)|LOGIN_FAILED|bad password|access denied|password mismatch|maximum authentication attempts exceeded|too many authentication failures|auth failed, \d+ attempts|failure of login through|fail login|unsuccessful (login|log-in|authentication) attempts?`), reRelayDenied)},
	{ID: "login_ok", Group: "Security and configuration", Name: "Successful login",
		Hint:     "An operator logged in to the device",
		Keywords: "login success / logged in / accepted password/publickey / LOGIN_SUCCESS / session opened",
		match:    text(rx(`login.?success|logg(ed|ing) in|accepted (password|publickey)|LOGIN_SUCCESS|session opened for user|\bsuccessful login`))},
	{ID: "config_change", Group: "Security and configuration", Name: "Configuration changed or saved",
		Hint:     "Device configuration was modified, committed or saved",
		Keywords: "CONFIG_I / configured from / CFGCHANGE / config changed/saved/commit / SHELL_CMD / UI_COMMIT / write memory",
		match:    text(rx(`CONFIG_I\b|configured from|CFGCHANGE|config(uration)?.*(changed|saved|commit|modif)|object attribute configured|SHELL_CMD|UI_COMMIT|write memory|configdownload completed`))},
	{ID: "emergency", Group: "Security and configuration", Name: "Emergency or alert severity received",
		Hint:     "Syslog severity <= 1 (Emergency / Alert)",
		Keywords: "Syslog severity <= 1 (0=emerg, 1=alert)",
		match:    func(m *Message, _ *recognition) bool { return m.Severity <= 1 }},
	{ID: "crit_or_above", Group: "Security and configuration", Name: "Critical severity or higher received",
		Hint:     "Syslog severity <= 2 (Critical or higher)",
		Keywords: "Syslog severity <= 2 (0=emerg, 1=alert, 2=crit)",
		match:    func(m *Message, _ *recognition) bool { return m.Severity <= 2 }},
	{ID: "error_or_above", Group: "Security and configuration", Name: "Error severity or higher received",
		Hint:     "Syslog severity <= 3 (Error or higher)",
		Keywords: "Syslog severity <= 3 (0=emerg, 1=alert, 2=crit, 3=error)",
		match:    func(m *Message, _ *recognition) bool { return m.Severity <= 3 }},
}

var catalogByID = func() map[string]*Event {
	m := map[string]*Event{}
	for i := range Catalog {
		m[Catalog[i].ID] = &Catalog[i]
	}
	return m
}()

// EventName returns the event name; unknown events return the ID itself.
func EventName(id string) string {
	if e := catalogByID[id]; e != nil {
		return e.Name
	}
	return id
}

// KnownEvent reports whether an event ID exists.
func KnownEvent(id string) bool { return catalogByID[id] != nil }

// classifyMax is how many leading bytes of the body event recognition looks at. Event keywords (module, mnemonic,
// "changed state to down" and the like) sit at the start; running dozens of regexps over a multi-KB tail costs over
// half a millisecond per long line and recognizes nothing more. Storage, full-text search and rule keywords still use the whole body.
const classifyMax = 1024

// head returns the first n bytes of s without splitting a UTF-8 character.
func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// classify tags a log with events.
func (m *Message) classify() {
	r := m.recognize()
	m.Events = m.Events[:0]
	recovered := r.calm()
	for i := range Catalog {
		if id := Catalog[i].ID; id != r.event && (faultEvent[id] && (recovered || r.event != "") || stateEvent[id] && (r.over || r.event != "")) {
			continue // "alert recovered" is not a fault, and the number of a log knows better than its words
		}
		if Catalog[i].ID == "reboot" && r.event == "none" {
			continue // of another device, as in "SonicWave unexpected reboot"
		}
		if Catalog[i].ID == r.event || Catalog[i].match(m, r) {
			m.Events = append(m.Events, Catalog[i].ID)
		}
	}
	if m.Light = m.lightReason(r); m.Minor() {
		// A minor log is treated as the lightest level: it does not carry the level-based events, so
		// "error or above" style rules do not fire on a cleared alarm or a configuration failure.
		m.Events = slices.DeleteFunc(m.Events, func(id string) bool { return levelEvent[id] })
	}
}

// HasEvent reports whether a log carries a given event.
func HasEvent(m *Message, id string) bool { return m.HasEvent(id) }

// HasEvent reports whether a log carries a given event.
func (m *Message) HasEvent(id string) bool {
	for _, e := range m.Events {
		if e == id {
			return true
		}
	}
	return false
}

// EventNames returns the event names, for display.
func (m *Message) EventNames() string {
	n := make([]string, len(m.Events))
	for i, e := range m.Events {
		n[i] = EventName(e)
	}
	return strings.Join(n, ", ")
}
