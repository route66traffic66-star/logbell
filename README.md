# Logbell

<p align="center"><img src="docs/logbell-logo.svg" alt="Logbell" width="120"></p>

**Your logs say "error." Your phone buzzes. One binary, with or without rsyslog.**

<p align="center"><img src="docs/logbell-demo-20261225-v5.gif" alt="An error log line rings the bell and buzzes a phone" width="920"></p>

Switch and server logs come in, the important lines alert you at once, and every line is archived raw, per device and per day. All setup in the web console (17 languages); no config files, no separate database.

## Run

Download from [Releases](https://github.com/route66traffic66-star/logbell/releases), then:

```bash
./logbell
```

Open `https://localhost:8080`, log in as `admin` with the temporary password printed at startup, point your switches' Syslog here. Rules for the key faults are on by default. Full steps: [quickstart](docs/quickstart.md).

No rsyslog? Logbell receives Syslog itself (UDP/TCP 514, TLS 6514). Already have rsyslog writing to disk? It can tail those files instead. It does not replace local rsyslog/journald or forward to a SIEM.

## What it does

- **Recognise** — Cisco, Huawei, H3C, ZTE, Juniper, Nokia, Dell, Extreme, Brocade, Ruckus, UniFi, Fortinet, Palo Alto, Check Point, Sophos, SonicWall, F5 and more; 47 built-in events (port down, BGP/OSPF loss, reboot, power/fan, login failure). Tick, don't write regex.
- **Alert** — event, field, regex, severity and device rules; "M times in N minutes"; a new rule takes one window that says what it will do and how often it would have fired in the last 24 hours; shadow mode first if you like. Every hit is recorded; a burst from one device arrives as one summary message. Rules can also tell you when it is over. Rules go to another machine as a file, with the severity of each set before anything is saved. Logs a device has never sent before can raise a warning of their own, once it has been listened to for seven days (off by default).
- **Incidents** — what is broken now and since when, on one timeline. An incident closes by itself when the device logs that the port or neighbor is back.
- **Notify** — 62 channels: DingTalk, Feishu, WeCom, Telegram, Slack, Discord, Teams, email, Webhook, PagerDuty and more. A delivery log shows every message, the alerts folded into it and the result for each channel, and sends it again to the ones that missed it. A duty roster can ring a person's own channels only in their shifts.
- **SNMP probe** — optional. Add a switch by IP, tick ports, get alerted when a port goes down and on traffic spikes and drops; every port can have its own interval, from 10 seconds to an hour, and trouble is rechecked every 10 seconds; the alerts also stand among the logs of the device; pause a port any time without losing its settings. SNMPv2c and v3.
- **Store and search** — raw archive in `data/hosts/<device IP>/<date>.log`, kept long-term; 90 days searchable in the console. The console checks the archive against its checksums and downloads the original logs of the days you choose; all settings back up as one encrypted file.
- **Watches itself** — if it drops logs or disk writes fail, it alerts you through the same channels. Data loss is never hidden.

## Sponsors

Logbell is free, Apache-2.0. Sponsors keep it going.

<p align="center"><img src="docs/sponsor-rack.png" alt="Two 46U sponsor racks, 22 empty early-bird slots" width="760"></p>

Early-bird slots are open. Your name goes on a slot, in the rack, on this page.

Early-bird price: a 4U slot is $576 a year. A 2U slot is $299 a year.

## More

[Quickstart](docs/quickstart.md) · [Docker and Raspberry Pi](docs/docker.md) · [Languages](docs/LANGUAGES.md) · [Architecture](docs/architecture.md) · [Compatibility](COMPATIBILITY.md) · [Security](SECURITY.md)

Inspired by [swatchdog](https://github.com/ToddAtkins/swatchdog), the classic log watcher formerly known as swatch. It did one job, and did it well, for many years. Many of us learned log alerting from it. Thank you.

Apache-2.0.
