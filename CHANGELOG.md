# Changelog

All notable changes to Logbell are recorded here, in English only.
The format follows Keep a Changelog; versions follow semantic
versioning.

## [3.12.2] - 2026-12-30

### Fixed

- On Linux, UDP syslog reception now reads datagrams in batches
  (recvmmsg) and hands them to a separate queuing goroutine, cutting
  packet loss during log bursts.

## [3.12.1] - 2026-12-30

### Fixed

- A port that is already down at the first SNMP reading no longer
  reports an absurd duration in the alert; the window is the time it
  was actually watched down before the alert.
- With HTTPS switched off (`-tls off`), opening the console over
  HTTPS now answers with a proper HTTP 400 explanation instead of a
  bare line of text.

## [3.12.0] - 2026-12-30

### Added

- Duty roster ("Monitor → Duty roster"). People have notification
  channels of their own, which ring only in the shifts they are on duty;
  a channel that belongs to nobody (the team's room, an on-call service)
  always rings. Three shifts a day that begin when you say, a plan for
  every day of the week that can be copied from day to day, and channels
  one person keeps silent on one day. When nobody on duty has a channel
  that is switched on, the admins hear it, and without admins everybody
  does: nothing is dropped. What is over goes to whoever is on duty then,
  and to every on-call service. The delivery log says whose channel a
  message went to. Everybody may look at the roster, administrators
  change it, every change is in the audit log, and a configuration
  backup carries it. Off until it is switched on. API: `/api/v1/duty`.
- Every notification channel has a number (`id`) in the API, by which the
  roster knows it. Programs that send channels without it keep working.
- Maintenance windows in the console: a time they start, and whether
  they repeat every day or every week. Until now only the API could do
  both.
- Log sources in the console: "Notify" sends the silence of a source,
  and its return, to the notification channels; silence can be noticed
  after 1 or 5 minutes as well.
- A backup of all settings as one encrypted file ("Backup & restore").
  It holds the credentials as well, and the certificate uploaded for the
  console, and is locked with a password (AES-256-GCM, PBKDF2 with
  600,000 rounds), so that another machine restores it without a copy of
  secret.key. The backup without a password stays as it is.
- "System → Receive" shows what to enter on a switch, router or
  firewall of 13 vendors so that it sends its logs here, with the address
  and port of this server filled in.
- Files to run Logbell in Docker on Linux, for amd64 and arm64
  (Raspberry Pi 4 and 5): `Dockerfile`, `compose.yaml` and a guide,
  docs/docker.md. You build the image yourself; none is published.
- "System → Archive" checks the archive against its checksums and names
  the files that were altered, are missing or have no checksum, and
  downloads the original logs of one device or all for the days you
  choose as one .log.gz. Before, both took a shell on the machine.
- Every message that says something is over says how long it lasted: also
  what SNMP reports, a source that is heard again, and each line of a
  message that sums up several. Before, only a single recovery read from
  a log did.

### Changed

- The Syslog listen address and the Syslog over TLS settings take effect
  when they are saved, without a restart. A port that cannot be opened
  is refused with the reason, and what was in use stays in use; before,
  the address was saved unchecked and the next start failed. Devices
  that are connected over TCP or TLS connect again. The same goes for a
  restored backup: an address that this machine does not have is named
  and not used. The startup flag `-syslog` still wins.
- An alert is about one port, neighbour or part. The ready-made rules for
  neighbours, tunnels, power supplies, fans, temperature, optical
  modules, addresses in conflict and others counted per device, so that
  one fault, and its acknowledgement, covered the next one on the same
  device. They now count by the port, or by the new field "Affected
  object" (`fault_object`). Rules saved by an older version, and those in
  an older backup, get the same fields once; rules you set up to count
  in another way stay as they are. An acknowledgement "for ever" of such
  a rule on a device was made for the device: what it is still about
  alerts once more and can be acknowledged by itself.
- A log whose severity is critical or worse is never shown as minor and
  always counts for the rules, whatever words it contains.
- A port that an administrator of a Juniper or Huawei device shut by hand
  no longer alerts as "Port down", as on the other vendors.
- `/healthz` has two more checks: `log_files` names a week of logs that
  was set aside because its file is damaged, and `certificate` says for
  30 days that a certificate is about to expire.
- A certificate that Logbell made for itself is replaced at the first
  start after it has expired. Its fingerprint changes: the program log
  has the new one for devices that check it. A damaged certificate that
  somebody else issued is never replaced: the start fails and says why,
  and the files stay as they are.
- Downloading the original logs from the archive needs an operator
  account, as the console button already did; a viewer account could
  ask the API for them.
- Opening a line of the log list no longer leaves "test rule" in the
  audit log.

### Fixed

- The channel list can be sent back to `PUT /api/v1/notify` the way
  `GET` returned it. Since 3.11.0 its `status` was refused as a field
  that does not exist.
- Log sources: the time a source may stay silent, chosen in the console,
  is saved. Every choice was saved as "off", so that only the API could
  switch the silence watch on. Check the setting of your sources.
- Webhook channel: choosing an example for the receiving API fills it in
  instead of showing an error.
- Hardening of the console and the audit log. Update if the console can
  be reached from networks you do not trust.
- A damaged file under `logs/` no longer keeps the program from
  starting: that week is set aside and everything else goes on.
- A rule that counts all devices together and has no cooldown lost alerts
  when several devices reported at the same moment. A message that sums
  up its alerts names every device, and a webhook message for such a
  rule carries `all_devices: true`.
- Port names that were not recognised, so that all such ports of a device
  counted as one and their return was not noticed: 50, 200, 400 and 800
  Gbit/s ports of Huawei and H3C, Bundle-Ether, AppGigabitEthernet, mgmt0,
  Arista Management, MikroTik ether, Linux names such as ens192, Aruba CX
  1/1/5. Juniper reth ports did not alert at all.
- Routing neighbours: a lost OSPF or IS-IS neighbour no longer rings
  "Port down" too, and the return of BGP, OSPF and IS-IS neighbours is
  recognised on H3C, FRR and VyOS, Arista and MikroTik.
- "Device restart" no longer rings when a service on a server reloads its
  configuration, nor "Power / fan" for words that end in fan.
- Email: an address that the server refuses no longer keeps the mail from
  everybody else on the list, and the delivery log names it. A server
  that closes the connection early after taking the mail no longer gets
  it several times.
- When a message had to be sent again, a later one about the same fault
  could overtake it, so that "down" arrived after "recovered".
- TCP and TLS: a log of more than 256 KiB closed the connection and took
  the logs behind it with it. Its first 256 KiB are kept.
- Watched log files: no lines are lost when logrotate gives the file a
  name with a date, and none are read twice with copytruncate.
- Logs without a device name in the header belong to the address they
  came from. Before, the next word was taken for the name, so that all
  firewalls were one device and failed logins were not added up.
- Logs with line breaks, with a byte order mark, and Chinese or Japanese
  text that was cut in the middle of a character are read correctly.
- Saving a rule that was not changed no longer alters a cooldown or
  window such as 1h30m.
- The first page no longer says "All clear" while a critical fault that no
  log ends, such as a failed power supply, is an hour old and still open.
- The audit log says which alert was acknowledged.
- `/healthz` and `/readyz` no longer answer 503 at the first start after
  an upgrade from 3.10 or older.
- An empty or damaged `tls.crt` no longer keeps the program from starting.
- Port traffic: growth from no traffic is over every percentage (above
  the traffic floor, as before), and two devices with the same name have
  alerts of their own, told apart by the address.
- A backup holds how long each log source may be silent.
- Texts: "Count: 0 in" in messages, three sentences that were still
  English in 14 languages, and advice of rule templates that named a
  silence the rules do not have.

## [3.11.8] - 2026-12-29

### Fixed

- H3C knowledge base templates match real lines again. The manual packs
  alternatives into one message text ("Pattern 1: ... Pattern 2: ...",
  or the same opening repeated with a different tail), so no single
  line could match the packed template; they are now split into one
  template per alternative, in the data and in the extraction script,
  which also joins an example whose body wraps onto the next line.
  Curly quotes, fullwidth colons and placeholder spellings such as
  [$1] and [ STRING] are normalized, and template matching ignores
  spacing around punctuation. Of 2,525 H3C entries, those whose
  template does not match their own example fell from 253 to 146,
  with 29 more whose example is truncated to a bare header in the
  manual; the rest are the manual contradicting itself. A test now
  holds that count so it cannot grow.

## [3.11.7] - 2026-12-29

### Fixed

- The vendor knowledge base was checked entry by entry against each
  vendor's official documentation. Entries whose mnemonic or message
  could not be found in an official source were removed (about 120
  across Cisco, Huawei, Juniper, Arista, Fortinet, HPE Aruba, BMC, F5,
  Palo Alto, MikroTik and Ruijie), and wrong severities, templates and
  examples were corrected to the official wording. 3,118 entries
  remain, H3C included.
- The index lag bound is atomic; a test shrinking it no longer races
  the writer goroutine.
- Event recognition now covers the official lines that check turned
  up: Fortinet link-monitor and IPsec tunnel-down, Huawei OSPF
  neighbor change and MAC-flapping module names, Juniper PEM input
  failure, Arista transient link down and fan failure, Cisco fan,
  memory and crash lines, and IPMI deasserted alarms no longer ring
  as faults.


## [3.11.6] - 2026-12-29

### Fixed

- Retention deletes exactly the expired lines. When a clock step back
  interleaved expired lines with unexpired ones, deleting by id range
  took the unexpired lines with it; a week file holding an unexpired
  line is no longer deleted whole either.
- Log ids are never reused, even after every log is purged and the
  store restarts.
- The search index watermark is stored with the index, so purging the
  newest lines and restarting no longer rewinds it, and under load
  indexing catches up to a bounded wait instead of falling further
  behind with every batch.
- A search of hundreds of words no longer becomes hundreds of
  predicates evaluated against every candidate line; past 32 words
  only the exact phrase is searched for.

## [3.11.5] - 2026-12-28

### Fixed

- Expiring a week of logs while searches or writes are using it no
  longer closes the file under them, and a week recreated after the
  clock stepped back into it is not deleted by the sweep that expired
  the old one.
- A device search over many lines sharing one timestamp keeps only the
  page asked for instead of gathering every hit first.

### Security

- After SNMPv3 engine discovery, an unauthenticated Report can no
  longer replace the engine state of an authenticated session.
- The plain-HTTP answer builds its HTTPS link from a validated host
  and a rebuilt path, so a crafted Host header or request path cannot
  send the browser elsewhere or inject markup into the page.

## [3.11.4] - 2026-12-28

### Fixed

- An incident nobody was told about because a maintenance window,
  acknowledgement silence or the alert digest held it back is now
  reliably reported when the window ends, including when the silence
  expires inside the window or the acknowledgement is cancelled.
  Incidents already told about are not reported again, a held incident
  is not closed for being quiet, and a recovery nobody was told about
  is kept as a record instead of being pushed on its own.
- Turning a source-silence watch off, or to record-only, ends its
  incident instead of leaving it firing for ever.
- Every way of asking for nothing but a severity counts as a catch-all
  rule, so it no longer rings a second time beside a named rule;
  ratio, absent and shadow rules are not silenced by one.
- Turning an absent rule away and back no longer raises an absence for
  the time it was away, and reported absences are collected instead of
  accumulating for the life of the process.
- Recovery lines no longer ring the fault they say is over, a calm
  word on a live fault does not make it minor, a port description
  naming what the port carries does not hide a port going down, and a
  bare "shutdown" next to a port is recognised as the administrator.
- A syslog frame cut short by the sender keeps the part that arrived
  instead of dropping the log whole.

### Security

- No notification channel can reach a cloud-metadata or link-local
  address, however the address is spelled, through a proxy, or through
  what a name resolves to at send time. LAN and localhost relays still
  work. A restored backup goes through the same channel checks.
- A channel parameter the channel type does not define is refused
  instead of being stored in plain text. The webhook CA file is read
  and parsed when the channel is saved, and network (UNC) paths are
  refused; a backup restore whose CA file does not exist on this
  machine is refused as a whole, so restore the CA file first or
  remove it from the backup.
- The audit log end marker is parsed strictly, and a record cut short
  after being marked as written is reported instead of being treated
  as a power failure. An audit log written before the marker existed
  reports an integrity failure once on the first start after upgrading
  (a cut-off end cannot be ruled out for it); the marker starts then
  and the next start is clean.
- Login lockout counts one place however its address is spelled
  (IPv4-mapped and zoned forms included), and a successful sign-in
  clears the place counter as well as the account's.
- A bare `null` request body is refused instead of being saved as the
  empty list, which used to wipe every rule or channel.

### Changed

- Rule excludes and raw-field regex conditions are settled in the same
  one pass over a line as the match expressions. Expressions too large
  for that pass are bounded in number, so reception cannot stall
  behind matching.

## [3.11.3] - 2026-12-28

### Fixed

- Log ids follow receive order even when the clock jumps back across a
  day boundary inside one batch, so history stays in the order lines
  arrived.

## [3.11.2] - 2026-12-28

### Fixed

- A webhook CA file path written with forward slashes is accepted on
  Windows as well.

## [3.11.1] - 2026-12-28

### Fixed

- An incident acknowledged during a maintenance window, with or without
  silence, is not reported again when the window or the silence ends.
- Text cut to a length limit no longer ends in half a character.

### Security

- Webhook URLs cannot target cloud-metadata or link-local addresses, on
  save or after template rendering; LAN and localhost relays still work.
  The CA file must be an absolute path to a regular file of at most 1 MiB.
- A request body with data after the JSON value is refused.

### Added

- History search understands `OR`, `AND` and `NOT` between words when the
  text as written finds nothing. Short-word branches compare only the
  newest lines, within the usual budget.

## [3.11.0] - 2026-12-28

### Security

- Five wrong passwords lock the account for the address they came from, not
  for everyone. IPv6 addresses of one /64 count as one place.
- The newest audit record is noted beside the log, so cutting off its end
  is reported by the check, at the next start and from then on.
- A request with a field that does not exist is answered with an error
  instead of the field being dropped.

### Changed

- All rules and all built-in events are matched in one pass over a line;
  the cost of a line no longer grows with the number of rules.
- Logs are stored first and indexed afterwards in small steps, so a burst
  no longer stands still while the full-text index merges. Searches walk
  an index and stop when the page is full instead of scanning.
- Maintenance windows can repeat every day or every week, by the local
  clock.
- The silence of a source can be pushed, per source; off as before.
- Two devices with the same name are told apart by their address.

### Fixed

- A log a rule knows by name no longer rings a second time through a
  severity-only rule, and calm lines (a UPS back on mains, a recorded
  command with DOWN in it) are no faults.
- The last logs of a device that hangs up over TLS are kept.
- A rule that waits for a log keeps its state across a restart, and what
  broke in a maintenance window and is not over when it ends raises its
  alert then.

## [3.10.0] - 2026-12-27

### Security

- The audit log no longer keeps the credentials of notification channels in
  plain text: request headers, proxy addresses and, for Slack, Teams and
  some twenty other types, the webhook address itself. Entries written
  before stay as they are; change those credentials if others can read the
  audit log.
- Changing your own password signs out every other session of the account,
  not only trusted devices.
- A source address that is locked after failed sign-ins is told so at once;
  the record of failed sign-ins is bounded.
- With HTTPS on, a write from a page of the plain HTTP address is refused,
  and the request token is compared in constant time.
- Restoring a backup that replaces the accounts signs the browser out.
- The list of notification channels no longer returns webhook addresses
  beyond scheme and host, or signing secrets. Sent back unchanged they keep
  the saved ones. Scripts that read an address from it must keep their own.

### Changed

- One busy device is parsed on all cores, still handled in the order its
  lines arrived, and event recognition needs about half the time.
- When the database cannot keep up, TCP senders are slowed down instead of
  lines being dropped. A disk that takes nothing for three seconds still drops
  and counts, so that alerts go on.
- Stopping no longer waits for notification retries; the next start takes
  them up.
- A channel whose message is being retried says so.
- A configuration backup carries maintenance windows and permanent
  acknowledgements.
- Logs reach the database within 200 ms (before: 500 ms).
- Rule names longer than 200 characters, blank ones, and maintenance
  windows that have already ended are refused.

### Fixed

- A monitored port saved without its speed showed 0 Mbps.
- "database is locked" when something else reads the database while logs
  are written.
- `-version` and `-help` print nothing else.
- The SBOM says the Linux binaries are built without cgo, as they are.

## [3.9.0] - 2026-12-26

### Changed

- Live page: what one rule says about one device is one row, so that 20
  ports of one switch no longer push the other devices out of sight. The
  row says how often, opens to every time with its port and log line, and
  one "Ack" answers all of it.
- Live page, log stream: a device that keeps saying the same is one row,
  the newest line with how often, which opens to the earlier ones. Lines
  that differ in numbers, addresses or port names only count as the same.
  "Fold repeats" switches this off.
- New rule: the window opens with the latest logs, one of each kind.
  Click one, then the words that matter; each becomes a condition that
  can be taken out again. The common faults are one click away. Devices,
  level, how often and the name are folded under "More settings", filled
  in as before, and the line above "Save" says what the rule will do.
- New rule: how serious it is, is chosen right there, without opening the
  settings. In a log that was clicked, the device and the type of log can
  be clicked like every word.
- Log rules: the list can be narrowed to one level. Ticked rules, or all
  of them, are switched on or off or given another level together. The
  "Enabled" column is a switch.

### Fixed

- A device whose logs name no host was called by its address with a "|"
  after it, in board faults, restarts and their notifications.
- Release binaries no longer report themselves as "modified": the release
  workflow wrote files into the source tree before it built them.

## [3.8.1] - 2026-12-26

### Fixed

- Live log streaming now stops promptly when a session ends, and
  signing out closes the stream in the browser first.

## [3.8.0] - 2026-12-26

### Fixed

- Creating a rule from a log on the Live page no longer replaces all
  alert rules with the new one when the rules page had not been opened
  yet. Rules, notification channels and SNMP devices are now changed on
  top of what the server has, so two administrators cannot undo each
  other's work. Before the update, open the rules page once before you
  create a rule from a log. Rules that were lost can be put back with
  one click under "Common rules".
- The raw archive no longer loses lines around midnight and when a disk
  write fails: a daily file is compressed only once it is complete, and
  the original is removed only after the compressed copy was verified.
- SNMP probe: an unticked port is no longer monitored after saving. Up
  to 3.7.2 unticking a port had no effect, and "Delete selected ports"
  deleted the ports that were ticked to be monitored.
- SNMP probe: the switch that turns a device on or off is visible, and
  the reason for a refused save is shown in the editor.
- SNMP probe: after a device restarts, ports are followed by name when
  their numbers changed; a counter that was reset is no longer reported
  as traffic; the alerts of a port that is paused or removed end.
- A settings backup contains the SNMP devices with their ports and
  limits, and restoring it brings them back. Backups made up to 3.7.2 do
  not have them and leave the devices alone when restored.
- History search returns the same results on every page and in every
  weekly database file.
- A source that is silent is noticed however many sources there are.
- The live stream stops as soon as the login ends.
- The console says when it cannot reach the server instead of showing
  old numbers, and loads what it missed after reconnecting.
- The description of a rule is shown in the chosen language, and says
  whether the rule also notifies when it is over.
- The fields of the change-password form and of the rule editor are
  named for screen readers.
- Creating a rule: searching for a fault finds it by its name in the
  shown language, not only in English; words typed into it match in
  upper and lower case; "Advanced settings" keeps what was entered; the
  words of a log are no longer translated; and "only this device" uses
  the address of the source when the log has no device name.
- A confirmation that is asked while a window is open is shown on top of
  it instead of behind it.
- Read-only accounts no longer see buttons for rules that would be
  refused.
- A message that was waiting for its next attempt when Logbell stopped
  is sent after the restart instead of being lost.
- A channel that refuses messages for good is reported as such, and not
  as having "failed 4 times in a row" after a single attempt.
- A digest counts every log line once. A port that went down ten times
  was reported with "55 hits", because the counts of overlapping windows
  were added up.
- History: the "No channel" mark is shown in the chosen language.
- The first start no longer says that a temporary password is above when
  the password was given with `-password` or `LOGBELL_PASSWORD`.
- Any number of browser tabs can be open. Over plain HTTP the seventh
  never loaded, because every tab kept a connection for the live stream
  and browsers allow six to one server. Only a tab that shows the Live
  page now has one; coming back to it loads what arrived meanwhile.
- The Live page says when logs could not be saved, for example because
  the disk is full, and what is wrong. It said "none dropped". The parts
  of Logbell that have a fault are named in the shown language, and the
  link leads to the page that shows more.
- An archive write failure no longer counts as a fault of the present
  until the next restart, only for ten minutes. The number of failures
  stays on the Archive page.
- Maintenance windows: devices whose logs come through a relay can be
  chosen. The list knew one device for each source address.
- The console asks for more contrast when the system does so in dark
  themes, too. It used the grey of the light themes there, which could
  hardly be read. The frame of the cards is back; surplus braces in the
  style sheet had disabled it and a few other rules.
- In Arabic and Urdu a date is no longer shown back to front.
- Some texts were shown in English or with the wrong words in other
  languages: "Repeat" for the new password, "OK" for a state, starts and
  stops of the service in the audit log and the faults of rules.

### Added

- Delivery log on the notification channels page: every notification with
  the time, the device, the rule, the number of alerts folded into it
  and the result for each channel. A line opens to all of its alerts
  with their logs and to the text that was sent. It can be searched by
  any alert in it and filtered by device, rule, channel and result.
  Notifications that are still being collected are listed with the
  seconds left. It starts with this version and is kept as long as the
  logs are.
- Delivery log: a notification that did not reach a channel can be sent
  again to that channel alone, or to all that lack it; a message in
  several parts continues with the first missing one. Channels that have
  it already do not get it twice.
- Port traffic: every port has its own interval, from 10 seconds to an
  hour, for one port or for several at once; a port without one follows
  its device as before. The page shows the interval of each port and when
  it was last read.
- SNMP probe: when something looks wrong, the port is read every 10
  seconds until that is certain, and again until it is over. With the
  default settings a port that is down is reported after 10 to 70 seconds
  instead of up to two minutes. It can be switched off for a device, and
  is off for devices whose confirm count was raised above two before the
  update, because they were meant to be slow.
- `GET /api/v1/notify/log`, `/notify/log/{id}`, `/notify/log/alerts` and
  `POST /api/v1/notify/resend`.
- New rule: one window instead of a three-step wizard and a separate
  one for rules from a log. Click a fault, type words, paste a line or
  pick a recent log and click the words that matter; severity, count and
  silence are filled in from the built-in rule for that fault. The
  window says in one sentence what the rule will do and how many alerts
  it would have raised in the last 24 hours, and points out a rule that
  reports the same already, too many alerts (with a button that limits
  them) and that no notification channel is switched on.
- `POST /api/v1/rules/preview` returns those numbers and hints. It is
  not recorded in the audit log, because it changes nothing and is asked
  after every change; the same now goes for `rules/summary`.
- Rule conditions can look at the whole log line (field `raw`), which
  includes the program name and the `%MODULE-3-NAME` part.
- Incidents page: everything one rule reports about the same thing is one
  incident, shown on a timeline with its duration, with acknowledge,
  close and a link to the logs around it.
- An incident ends by itself when the device logs that the port,
  neighbor or other fault is over. A rule can also notify about that
  ("Also notify when it is over"); new installations do so for BGP and
  OSPF / IS-IS neighbors. An incident that nothing can end closes after
  24 hours without another alert, and one whose recovery was never
  logged after 7 days. This includes those left open by 3.7.
- SNMP port alerts are also recorded as logs of the device (module
  `SNMP`), in the live stream, in the history and in the filter by
  device. They do not count as a sign of life of a silent log source.
- `GET /api/v1/incidents` takes `since`. `PUT` of rules, channels and
  SNMP devices accepts `If-Match` and answers 412 when the list was
  changed since it was read. The rule summary also returns its `parts`.

### Changed

- Logs are handled about twice as fast: on four cores a single sender
  gets more than 20000 lines a second onto the disk instead of 9000, at
  half the processor time for each line. Rules that search for text are
  first checked for a word that every match must contain.
- The colours of all themes were adjusted so that every text is readable
  on every row and label.
- All lists of the console look alike: rows alternate between light and
  tinted, on the computer and on the phone.
- On a phone the header takes one row, alerts come first on the Live
  page, and a rule, an account or a log takes a few lines instead of
  half a screen. What is only needed to manage a list is left out there.
- Rules: the condition names a fault with its description instead of the
  search pattern behind it, which is shown when the pointer rests on it.
  "Never matched" is no longer red; it is not a fault.
- Audit log: the details of a long request are folded instead of filling
  the page.
- SNMP probe: a device that does not answer raises an alert only when
  that is switched on for it ("Alert when the device does not answer").
  It is off for all devices, also after an update, because an outage of
  the network between Logbell and the switches raised one alert for each
  of them; those that are open at the update are closed.
- Port traffic: a port that cannot be read says "No SNMP data" instead of
  showing its last values. The red list above the table is gone; the line
  of the device names the reason and the next attempt, and a small label
  at the top narrows the list to such devices.
- Port traffic: the ports stand below their device, in rows that
  alternate between light and tinted, with the status as a coloured
  label. On a phone the page only shows the ports and their rates;
  settings, and the SNMP probe page, are for a larger screen.
- SNMP probe editor: the device has a panel of its own with its settings
  in groups, and the limits of a port are in a second line below it, so
  that the table fits the page and Save and Delete stay close to the
  port. Changed rows are highlighted.
- SNMP probe: a port whose status the device itself calls unknown is no
  longer reported as down.
- SNMP probe: a device that does not answer is asked again after 10
  seconds; after about 30 seconds the attempts become less frequent, down
  to every 5 minutes, and take two small requests each. Any number of
  devices that are down no longer delays the others. The page says when
  the next attempt is, and saving the device tries at once.
- SNMP probe: polls are spread over time instead of all starting in the
  same second, and ports with different intervals share requests. A
  change to one device no longer polls all the others.
- SNMP probe: a counter that stands still is taken for "no traffic" only
  after 30 seconds. Many devices bring their counters up to date only
  every 10 to 30 seconds, and read faster than that they seemed to stop
  and to surge in turns.
- SNMP alerts say how long the problem was observed, such as "70s",
  instead of the interval times the count.
- SNMP probe editor: a ticked port is monitored. A changed port has its
  own Save and Undo in its row (Enter saves it too), the device settings
  have theirs, and "Save all changes" does everything at once. Saving
  stays on the page, at the same row; leaving with changes asks first.
  Only what was changed is sent, so changes made elsewhere stay.
- SNMP probe editor: an unticked port keeps its settings. A single port,
  or all that are not monitored, can be deleted; that is asked about and
  done at once. The traffic of the ports is refreshed while editing.
- Port traffic: "Edit" changes one port in a dialog on the same page
  instead of opening the editor of the whole device.
- The notification channels page shows whether messages are delivered,
  and the last error.
- Static files are compressed and revalidated, and the log source list
  and archive statistics no longer read the whole data set.

## [3.7.2] - 2026-12-25

### Fixed

- The live log rule filter now matches the recorded rule name exactly,
  including when a text search falls back to the recorded rule matches.
  Wildcards and partial names no longer return unrelated logs, and a
  rule filter is no longer dropped on that fallback path.
- Incident summary counts no longer ignore database read errors.
- The top navigation stays centered on wide screens.

## [3.7.0] - 2026-12-24

### Added

- Alert digest: alerts from the same device and rule are collected
  for 15 seconds and sent as one summary notification; during a
  continuing storm a digest goes out every 60 seconds. Targets are
  listed in full (paged), pending digests survive a restart, and a
  persistence failure sends immediately instead of holding the alert.
  The digest can be switched off and retimed on the notification
  channels page.
- Incidents view of grouped alerts with acknowledge and resolve,
  covered by the permission matrix and OpenAPI.

## [3.6.0] - 2026-12-24

### Changed

- The product name is now written Logbell everywhere.
- Change password and the version moved into System overview; the
  password form is inline instead of a dialog, and the top bar no
  longer carries the version.
- The monitored ports page is now called Port traffic.
- Alert rules are sorted with enabled rules first by default.
- The file watcher section says plainly that it reads files rsyslog
  already writes and does not start rsyslog.

### Added

- The live log filter can filter by alert rule, sharing the rule list
  with the maintenance window form (`rule` parameter on
  `GET /api/v1/logs`).

### Fixed

- Creating a maintenance window works when the server clock is ahead
  of the browser: the console sends a duration and the server
  computes the end time (`duration_minutes` on `POST /api/v1/mutes`).

## [3.5.2] - 2026-12-24

### Changed

- Five colour themes (light, gray, slate, navy, black), the same set
  as vyos-sflow, picked with dots in System overview and kept per
  browser. The version in the top bar is plain single colour again.

## [3.5.1] - 2026-12-24

### Fixed

- Discovering an unreachable device fails in about three seconds with
  a short message instead of appearing to hang for twelve.
- The "Configuration changed or saved" seed rule renames from its
  legacy Chinese name on upgrade like the other seeds.
- Last poll never shows a future time when the server clock is ahead.
- The version digits use saturated multi-colour styling.

### Added

- The SNMP device list has an enable/disable switch per device.

## [3.5.0] - 2026-12-24

### Fixed

- "Show undescribed" is now a switch and actually filters: a port
  whose description is empty, a dash, or just its own name counts as
  undescribed, so devices that echo the port name into the alias no
  longer defeat the filter.
- Saving selected ports enables the device. A discovered device could
  stay disabled while its ports were saved as monitored, so the
  Monitored ports page showed "Device disabled" and no traffic values
  even though discovery worked.
- Legacy Chinese seed rule names rename to the English seed name on
  upgrade even when the rule was retuned or still matches by the old
  regex instead of an event; rule names in the console follow the
  interface language.

### Changed

- The logo is larger with the LogBell name to its right, and the
  version in the top bar uses multi-colour digits.

## [3.4.1] - 2026-12-24

### Added

- Monitored ports can be paused and resumed, per row or in batch, on
  the Monitored ports page. A paused port keeps its settings but is not
  polled and does not alert; its status shows Paused instead of stale
  rates. When every monitored port of a device is paused, no SNMP is
  sent to it and no device-unreachable alert fires. Resuming starts
  from a fresh counter baseline, so the first sample only seeds the
  baseline and traffic during the pause cannot false-alert.

### Fixed

- Acknowledged alerts no longer reappear as unacknowledged: a recovery
  ends an ack's silence window without deleting the ack, a
  re-acknowledgement cannot move an ack's coverage backward and
  resurrect newer cards of the same group, ack identity ignores stray
  whitespace in rule/key, and the console drops stale refresh replies
  that could bring acknowledged cards back. Two groups acknowledged
  one after the other both stay acknowledged, and a single old alert
  stays acknowledged across refreshes, repeat firings and recovery.

## [3.4.0] - 2026-12-24

### Fixed

- Acknowledging an alert now clears every unacknowledged card of the
  same group up to the clicked card, in the console and the batch API;
  acknowledged groups no longer reappear after a refresh. New alerts
  after the acknowledgement still notify; no default silence.
- Vendor knowledge-base entries corrected (Arista, Huawei, Juniper,
  Ruijie, HPE, MikroTik, Palo Alto), event mapping kept, Lenovo XCC
  code recognition tightened to the official FQXS format.
- SNMP device list: duplicate device/address columns merged, the save
  button only appears while editing ports, and last-poll times are
  serialized in UTC so the console shows browser local time.
- Console: subtitle removed, larger two-line logo, version at the top
  right of the account, fixed navigation width, sub-navigation wraps
  instead of cutting off, SNMP add row labelled Device IP / Community
  with the add button on the right, port table spacing, Tag renamed to
  Note in all languages with hover hints for Note and Floor, and the
  show-undescribed switch always visible in the toolbar.

## [3.3.2] - 2026-12-24

### Fixed

- Mixed-language console text: rule names seeded by Chinese-era
  versions are renamed to the English seed name on load (only when the
  rule is otherwise untouched), so they follow the console language
  instead of staying Chinese in every language. History keeps the old
  name; user-renamed or retuned rules are left alone.
- Vendor template names, descriptions and tuning notes, event hints,
  channel group and field labels, audit actions and system alert names
  now have translations in all 16 console languages.
- Linux knowledge-base notes are in English like the other vendors.

## [3.3.1] - 2026-12-24

### Fixed

- Vendor template mnemonics corrected against official documents
  after a second verification pass: Huawei LCCP/ROUTETHRESHOLDEXCEED/
  DAI_DROP_PACKET/HRP core state, Juniper VCCPD_PROTOCOL_ADJDOWN/
  JSRPD_RG_STATE_CHANGE/BGP_PREFIX_THRESH_EXCEEDED, Arista
  CAPACITY utilization/PROCESS_TERMINATED/BGP notification, Ruijie
  RLDP link-detect-error/NFPP_ARP_GUARD, HPE VSF vsfd, Cisco vPC and
  EtherChannel branches. The unverifiable Arista CoPP template was
  removed.

## [3.3.0] - 2026-12-24

### Added

- Vendor knowledge base for Cisco, Huawei, Juniper, Arista, FortiGate,
  Palo Alto, F5, BMC, HPE Aruba, MikroTik, and Ruijie: about 680
  curated messages with sources, benign negative samples, and event
  mapping, on top of the H3C and Linux data.
- 22 verified high-frequency vendor faults are enabled on fresh
  installs with no cooldown (vPC/MLAG/M-LAG split, UDLD, storm
  control, BGP prefix limits, stack member loss, HA failover,
  IPsec tunnel down, virtual server unavailable, uncorrectable
  ECC, drive fault, VSX peer down, and similar). Existing installs
  are unaffected. Every other vendor rule stays a manual template;
  noisy rules such as blocked-threat alerts are never default-on.
- The knowledge base works at runtime: fired alerts and rule
  suggestions carry the matched vendor note and official doc link,
  and `GET /api/v1/kb` plus `GET /api/v1/kb/explain` search and
  explain log lines. FortiGate, Palo Alto, F5, MikroTik, HPE, and
  Dell BMC log formats are now recognized natively.
- Each default rule has positive and negative regression samples;
  vendor coverage cases cover every vendor template.

### Removed

- Unverifiable synthetic vendor data (A10, Hillstone, ZTE, Sangfor,
  DPtech, Renzixing) and fabricated or mismatched messages found
  during official-document verification.

## [3.2.0] - 2026-12-24

### Removed

- Port threshold match mode (any/all), the per-device description
  filter, drop-and-down-only, and the uplink preset. Ports are picked
  by hand, so alerting no longer depends on port descriptions.

### Added

- Port picker search by port name or description, a description
  column, and a show-undescribed toggle; described ports show by
  default. Search only helps picking; nothing is stored as a rule.
- Monitored ports alert on link down (after the confirm count) and
  on recovery.

## [3.1.0] - 2026-12-24

### Added

- Port traffic thresholds gain a match mode: any threshold (ratio or
  absolute, the default) or all thresholds (every enabled ratio and
  absolute threshold must hit). A device-wide default can be set, and
  each port inherits it or overrides it explicitly.
- Port alerting can be limited by port description per device: all
  ports (the default), only ports with a description, or only ports
  whose description contains one of a comma-separated keyword list.
  Ports outside the filter never alert. A drop-and-down-only option
  suppresses traffic surge alerts, and an opt-in uplink preset on the
  monitored ports page sets the keyword filter (uplink, core, trunk)
  plus drop-and-down-only in one click; nothing is pre-selected.
- Monitored ports now alert on link down (after the confirm count)
  and on recovery, subject to the description filter.

### Fixed

- SNMPv3 authentication is placed by offset in the packet.
- A data race in log queries across shards is fixed.

## [3.0.0] - 2026-12-23

### Changed

- Code, comments, built-in rule names, errors, logs and notifications are in English. Server messages are shown in English in every console language.
- The console is written in English and offered in 17 languages: English, Chinese, Spanish, French, Portuguese, German, Russian, Japanese, Korean, Indonesian, Vietnamese, Arabic, Hindi, Bengali, Urdu, Turkish and Thai. Arabic and Urdu are laid out right to left.
- Log recognition expects devices to log in English. Recognition of Chinese keywords is removed, as is Sangfor-specific parsing.

### Removed

- Upgrade support for data directories written before 3.0.0: the migration code and the old fields it read. Start 3.0.0 with an empty data directory.

### Fixed

- The account name in the header is no longer cut off on wide screens.
- Operator-typed group field names are escaped in the rules table.
- An invalid backup file shows a translated message instead of the browser's JSON error.
- A long option no longer widens the system page on phones.
- Lists typed with full-width punctuation are still split into separate values.
