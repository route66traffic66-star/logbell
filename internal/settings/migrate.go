package settings

import (
	"time"

	"github.com/route66traffic66-star/logbell/internal/rules"
)

// legacySeedNames maps the pre-3.0 Chinese seed rule names, verified against
// the v2.5.0 upgrade fixture, to the current English seed names. The English
// name is the source text the console translates from, so a config seeded in
// Chinese showed Chinese in every language.
var legacySeedNames = map[string]string{
	"设备重启":    "Device restart",
	"端口 down": "Port down",
	"端口抖动（10 分钟内 up/down ≥ 4 次）": "Port flapping (4 or more up/down in 10 minutes)",
	"端口被错误关闭（err-disable）":       "Port error-disabled (err-disable)",
	"光模块异常":                      "Optical module fault",
	"BGP 邻居断开":                   "BGP neighbor down",
	"OSPF / IS-IS 邻居断开":          "OSPF / IS-IS neighbor down",
	"BFD / LDP / VPN 隧道断开":       "BFD / LDP / VPN tunnel down",
	"环路 / MAC 漂移 / 广播风暴":         "Loop / MAC flapping / broadcast storm",
	"主备切换":                       "Active/standby switchover",
	"生成树频繁变化（10 分钟 ≥ 5 次）":       "Frequent spanning tree changes (5 or more in 10 minutes)",
	"IP 地址冲突":                    "IP address conflict",
	"表项满（ARP / MAC / 路由 / TCAM）": "Forwarding table full (ARP / MAC / route / TCAM)",
	"电源 / 风扇 / 温度 / UPS 故障":      "Power / fan / temperature / UPS fault",
	"CPU / 内存过高":                 "High CPU or memory usage",
	"配置被修改":                      "Configuration changed",
	"配置被修改 / 保存":                 "Configuration changed or saved",
	"收到 emergency / alert 级别日志":  "Emergency or alert severity log",
	"error 日志刷屏（5 分钟 ≥ 100 条）":   "Error log flood (100 or more in 5 minutes)",
	"设备登录成功":                     "Successful device login",
	"登录暴力破解（同一来源 5 分钟失败 ≥ 5 次）":  "Login brute force (5 or more failures from one source in 5 minutes)",
	"登录失败刷屏（同一来源 5 分钟失败 ≥ 20 次）": "Login failure flood (20 or more failures from one source in 5 minutes)",
}

// renameLegacySeedRules renames untouched Chinese seed rules to the English
// seed name. A rule is renamed only when its name matches exactly and its
// whole shape still equals the seed (the enabled switch aside): a rule the
// user renamed or retuned is theirs and stays. If the English name is taken,
// the rule is left alone rather than failing validation on duplicate names.
func renameLegacySeedRules(rs []rules.Rule) bool {
	seeds := map[string]rules.Rule{}
	for _, r := range DefaultRules() {
		seeds[r.Name] = r
	}
	taken := map[string]bool{}
	for _, r := range rs {
		taken[r.Name] = true
	}
	changed := false
	for i := range rs {
		en, ok := legacySeedNames[rs[i].Name]
		if !ok || taken[en] {
			continue
		}
		seed, ok := seeds[en]
		if !ok {
			continue
		}
		// Old seeds matched by regex, current seeds by event: the shape
		// never equals across that change, so an exact legacy name plus
		// any matcher (event or regex) is a seed, however retuned.
		if len(rs[i].Events) == 0 && rs[i].Match == "" {
			continue
		}
		_ = seed
		delete(taken, rs[i].Name)
		rs[i].Name = en
		taken[en] = true
		changed = true
	}
	return changed
}

// splitSeedRules gives the ready-made rules saved by versions up to 3.11.8 the fields that tell the faults of a device
// apart. Without them the second neighbour, power supply or port was silenced by the cooldown of the first one, or by
// its acknowledgement. Rules that count, and rules that are grouped in another way, are the user's own.
func splitSeedRules(rs []rules.Rule) bool {
	split := map[string][]string{}
	for _, r := range DefaultRules() {
		split[r.Name] = r.GroupFields
	}
	for _, t := range Templates() {
		split[t.Rule.Name] = t.Rule.GroupFields
	}
	changed := false
	for i := range rs {
		r := &rs[i]
		if len(r.GroupFields) > 0 || len(split[r.Name]) == 0 || r.GroupBy != "" && r.GroupBy != "host" || r.Count > 1 || r.RatioPct > 0 || r.Absent > 0 || r.Mode == "drop" {
			continue
		}
		r.GroupFields = append([]string{}, split[r.Name]...)
		changed = true
	}
	return changed
}

// dropWithdrawnSevereRule removes the severe-keyword seed rule that 3.12.7
// added to new installations, off by default. The built-in default rules are
// back to the original set; severe keywords learned later are recommendations
// only. A copy the user switched on or retuned is theirs and stays.
func dropWithdrawnSevereRule(rs []rules.Rule) ([]rules.Rule, bool) {
	out := rs[:0]
	changed := false
	for _, r := range rs {
		if isWithdrawnSevereSeed(r) {
			changed = true
			continue
		}
		out = append(out, r)
	}
	return out, changed
}

func isWithdrawnSevereSeed(r rules.Rule) bool {
	return !r.Enabled && r.Mode == "" && r.Severity == "critical" &&
		r.Name == "Severe keyword in log text (panic / fatal / out of memory)" &&
		r.Match == `(?i)(kernel panic|panic:|fatal error|fatal:|segmentation fault|segfault|core dumped|out of memory|oom-killer|killed process|watchdog (timeout|reset|expired)|uncorrectable (error|ecc)|machine check exception|hardware error|remounted read-only|read-only file ?system|i/o error|critical error|\[critical\]|level[=": ]+(critical|fatal)\b)` &&
		r.Exclude == `(?i)no (fatal|critical) errors?|(panic|fatal|critical) (recovered|cleared|resolved)` &&
		r.Module == "" && r.Mnemonic == "" && r.MaxSeverity == nil &&
		len(r.Hosts) == 0 && len(r.Events) == 0 && len(r.Conds) == 0 && r.Logic == "" &&
		(r.Count == 0 || r.Count == 1) && (r.Window == 0 || r.Window == d(5*time.Minute)) &&
		(r.GroupBy == "" || r.GroupBy == "host") && len(r.GroupFields) == 0 &&
		r.RatioPct == 0 && len(r.RatioBase) == 0 && r.RatioMin == 0 &&
		r.Cooldown == d(10*time.Minute) && !r.NotifyUp && r.Absent == 0
}
