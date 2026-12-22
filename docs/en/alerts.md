# Telegram alerts

A message is short: what happened, where and why — one line per host or node with the start time and the reason. Once everything is fixed a recovery message arrives. The explanation of an alert is in Grafana, in the rule card.

```
🔴 Хост не работает
• 🇷🇺 Relay 1 · Основная → Node 1 — с 16:34 UTC · не работает вход (прокладка, CDN), нода отвечает
```

The reason in the line: for a host — the verdict (blocked in Russia, broken entry, node not responding, see [Check from Russia](probes.md)); for route checks — timeout, closed connection, TLS or DNS error of the check website (a refusal or an error of the host itself usually looks like a closed connection or a timeout); for "bypasses ‹check›" — which node's IP the request went out from; for "exits in the wrong place" — the exit country and network; for a website — the response code or "no response"; for a certificate — days left; for "clients vanished" — how many there are now; for "node overloaded" — the CPU or memory percentage. The reason is not part of the alert labels, so a change of reason does not cause extra "recovered" and "down" messages. While something is still down, a reminder comes every `repeat_minutes` (60 min); for certificates — once a day.

| Alert | How it is detected | Sent to |
|---|---|---|
| Host is down | the host's verdict is not "works" for two checks in a row: it does not open from any probe in Russia (hosts of Moscow nodes — from the monitoring server), and the reason comes from the monitoring server's checks through the entry and on the node. After the arrow the message names the node the host leads to: "Relay 1 · Reserve → Node 1" | all chats |
| "‹check› is down" (WARP, Psiphon…) | the address of a route check from `[[check]]` does not open through the host | all chats |
| Traffic bypasses ‹check› | `egress = "other"`: the address opened, but the reply came from the IP of one of the panels' nodes — the request went out directly. Usually the exit is down and the balancer switched to direct. A node that goes online from a different IP than the one in the panel (NAT) is not covered | all chats |
| ‹Check›: exit not from the node IP | `egress = "node"`: the reply came from a different IP than the node's — the traffic went to another exit | all chats |
| ‹Check›: exit in the wrong place | `egress_country` / `egress_asn`: the exit country or network is not the expected one (DB-IP Lite database) | all chats |
| Clients vanished from a node | the node is connected to the panel, an hour ago it had users, now almost nobody. Looks like IP blocking | all chats |
| Outbound not responding | clients send requests to an outbound (e.g. `psiphon-out`) but almost no responses come back. **Disabled** (paused in Grafana): the outbounds sit behind balancers with a fallback, and uploading a file looks the same as a failure. A real chain failure is caught by the route checks | — |
| Panel API unreachable | the panel does not respond, wrong address or token | all chats |
| Panel is slow | a panel process (api, scheduler or processor) responds slower than `panel_lag_ms` (200 ms) for 5 minutes | all chats |
| Panel process restarted | the process uptime was reset. With the bot: if the panel version changed in the last 40 minutes it was an update, and a quiet line "panel updated to …" arrives; same version means a crash, and the alert comes with sound | all chats |
| Panel uses too much memory | a panel process uses more than `panel_memory_mb` (1024 MB) for 15 minutes | all chats |
| Russian blocklist: scanners see a block | `[rkn] token`: cheburcheck scanners inside Russian operators' networks see the address blocked (at least two of them). The message gives the kind: TSPU, by SNI, DNS spoofing; which ISPs — in the report and on the dashboard | all chats |
| Russian blocklist: address listed | `[rkn]`: a node IP or a service domain is in the RKN registry, a blocked subnet or a CDN (per cheburcheck.ru). The message says what was found | all chats |
| Probe from Russia is silent | a probe has not sent results for 10 minutes: the host verdict is computed without it (without all probes — from the monitoring server only) | all chats |
| Website down / from Russia | a page from `[[site]]` does not respond from the monitoring server or from the probes in Russia | all chats |
| Certificate expires soon | the site has less than 14 days left | all chats |
| Node overloaded | 15-minute average load above 0.9 per core or more than 90% memory used; fires after 2 minutes (thresholds: `[alerts] node_load`, `node_memory`, `node_overload_minutes`) | all chats |
| Xray crashed on node (out of memory) | Xray restarted after the OOM killer fired or available memory dropped below `node_mem_available_min` in the previous 15 minutes (without node_exporter — memory used above `node_memory` per the panel API). Planned restarts after profile edits never alert, however many | all chats |
| Node running out of memory | `[node_exporter]`: available memory (MemAvailable) below `node_mem_available_min` (15%) for 2 minutes | all chats |
| Node memory draining fast | `[node_exporter]`: at the 15-minute trend memory runs out within 30 minutes, or Xray grew by more than `xray_rss_growth_mb` (500 MB) in 15 minutes (Xray memory comes from the `rwmon-egress` cron). An early warning, before the crash | all chats |
| OOM killer on node | `[node_exporter]`: the kernel killed a process for lack of memory | all chats |
| TCP connection spike on node | `[node_exporter]`: more than `tcp_spike_min` (5000) TCP sockets and `tcp_spike_ratio` (2) times the previous day's peak, or conntrack more than 80% full. This is what a routing loop between nodes or an attack looks like | all chats |
| Geo databases not updating | `[node_exporter]`: geoip.dat or geosite.dat on a node is older than 2 days (the age is written by the `rwmon-geodata` cron from [node/install.sh](nodes.md)). The core stopped updating them: the geodata block is gone from the profile or the node can't reach GitHub | all chats |
| Exit down on node | `[node_exporter]` and the `rwmon-egress` cron on the node ([node/install.sh](nodes.md)): an exit (warp, warpcli, psiphon) has not opened the page for 3 minutes while the node itself reaches the internet directly. Or the check on the node has not run for 5 minutes | all chats |
| WARP not via Cloudflare | the WARP exit answers, but Cloudflare trace shows `warp=off` | all chats |
| Proxy not responding | a remote SOCKS/HTTP outbound from the profiles has not worked for 3 minutes: timeout, refused, wrong credentials | all chats |
| Gemini not working | `[gemini]`: through the host Google refuses the exit IP (twice in a row), shows a captcha or Gemini does not answer (three times in a row). The host itself works | the panel's chat |
| Gemini check does not understand the answers | `[gemini]`: an unknown answer through every host for an hour — Google changed the format, the check needs an update | all chats |
| Node metrics missing | `[node_exporter]`: Prometheus has not been able to scrape the node for 10 minutes — usually the node firewall still allows 9100 only from the old monitoring IP | all chats |
| Hosts are not checked | the host exists in the panel but the checker does not see it (e.g. xray-checker failed to load the list) | all chats |
| reporter / host checks not working | the monitoring itself is broken. "reporter not responding" is sent by Grafana itself, without buttons: the bot is down at that moment | all chats |

A node disconnecting from the panel is not tracked here: Remnawave sends a webhook for that itself.

## Bot with buttons (`[bot]`)

With a `[bot]` block, alerts are sent by a dedicated monitoring bot and every message gets buttons:

- **🔕 1 h / 6 h / 24 h** and **Mute forever** — silence the hosts in this message. The message is updated in every chat: "Muted until 05:20 — Alex" plus a "Restore notifications" button. Muting is shared across chats: when one admin mutes, everyone sees it. Failures of other hosts under the same rule still arrive. When a message lists several addresses, **🔕 <address>** buttons each silence only their own address forever, the rest keep arriving (restore via /status);
- **Details** — in the same message: the rule, when it started, how long it lasts, the reason, the address, how long the check failed over the last 24 h; for RU blocks — which providers block it, at which layer (DNS, TCP, TLS) and since when; for a site unreachable from RU — where the request stops on each probe. Facts only, no advice (the rule description stays in Grafana). "Back" restores the alert;
- **Open in Grafana** — if Grafana is reachable by domain (`GRAFANA_DOMAIN`).

Commands (only for `admins`):

| Command | Shows |
|---|---|
| `/status` | nodes per panel, hosts per check, websites, blocklists, how many alerts are firing; "What is firing" lists them, muted ones marked |
| `/mutes` | what is muted, until when and by whom; restore one by one or all |
| `/work` | maintenance mode for an hour: alerts arrive without sound and marked "maintenance", and the daily report marks that time so restarts don't read as failures; buttons "+1 hour" and "End maintenance" |
| `/settings` | turn alert groups on or off (nodes and hosts, probes from Russia, blocklists, panels, websites and certificates, exits and proxies, the monitoring itself) and the daily report; how often to remind while it is still broken (30 min – 6 h); quiet hours — messages arrive without sound |

Messages are Telegram rich messages (tables, collapsible blocks, time in the reader's time zone). If the client or Telegram rejects them, the same goes out as a regular message with buttons. Mutes and settings are stored by reporter (`bot.json` in its volume) and survive restarts; Grafana still sees every alert as is.

If Telegram is temporarily unavailable, messages are not lost: the bot keeps retrying until they are delivered and marks a message that arrived late.

The bot needs its own token: it receives buttons via `getUpdates`, and two listeners on one bot steal each other's clicks. The panel's bot or IP Limiter's bot won't do; a bot that only sends (for example, a backup bot) will. `rwmon check` reports if the bot has a webhook set.

## Daily report

At the configured time the daily report goes to all chats:

- what changed in GeoCheck (e.g. "Google used to see the node as FI, now RU"). "Needs attention" lists only what is new since yesterday, everything unchanged is a single line; Russian nodes and services from `routed_services` are not highlighted;
- failures of the day: one server in two panels — one line, failures shorter than `short_minutes` (2 min) — one line "and N more short ones"; for a host — the verdict: did not open from Russia, broken entry, node did not respond; a probe from Russia silent for more than 5 minutes — a separate line;
- per panel: users, new and expired during the day, peak clients and traffic per node.

With the bot (`[bot]`) the report opens with a verdict: "✅ All good" or "⚠️ Needs attention" with a list — websites down, an address listed or blocked by scanners, a node overloaded for more than 15 minutes in a day, geo databases not updating, a reboot needed after updates, a certificate with less than 30 days, new GeoCheck problems. Maintenance windows get their own line. Then, briefly: a table of panels (online, last 24 h, traffic to clients ↓ and from clients ↑), failures in one line with the longest one, websites and the nearest certificate, GeoCheck and blocklists. Details are in collapsible blocks: nodes of each panel (clients now / peak, ↓, ↑, outbounds), failures as a list, GeoCheck and blocklists. A blocklist hit muted in the bot is not counted. The report can be turned off in `/settings`.

One HTML report for the day is attached: cards with the key numbers, a timeline of failures, nodes of each panel with client traffic in both directions, outbounds and server network (received / sent), GeoCheck (country per service, changes, unavailable services, the full table and per-node breakdown — collapsed), websites with certificates and blocklists. The report follows the light or dark theme.
