# Configuration

**`config.toml`** — everything about the panels. Every field is described in [`config.full.example.toml`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/config.full.example.toml) (comments in Russian): copy the block you need into your `config.toml`. The short [`config.example.toml`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/config.example.toml) is enough to start, and `install.sh` fills in the same fields.

One panel — one `[[panel]]` block:

| Field | What it is |
|---|---|
| `id`, `title` | a short Latin id (label on charts) and a human-readable title |
| `api_url`, `api_token` | a panel on the same server — `http://127.0.0.1:3000`, another one — its domain |
| `monitor_user`, `host_tag`, `host_tag_lite` | whose subscription and which hosts to check. `host_tag = "*"` means all hosts of the user without tags; balancers are skipped |
| `exclude_hosts` | hosts not to check, by name |
| `host_tag_no_warp`, `host_tag_no_psiphon` | only for old settings without `[[check]]`: WARP and Psiphon exclusion tags |
| `host_suffix` | a suffix for host names so hosts of different panels don't get mixed up. Empty for the first panel, " · title" for the others |
| `exclude_nodes` | nodes (names or tags) not to watch. Nodes disabled in the panel are hidden automatically |
| `geocheck_exclude` | nodes where GeoCheck is not run |
| `host_exit` | where a host leads, for alerts: `{ "Relay 1" = "Node 1" }`. Only needed for hosts behind Cloudflare or a relay — when the host address matches a node IP, the node is found automatically |
| `node_address` | the public IP of a node whose panel address is internal (a node on the panel server itself, `172.18.0.1`): `{ "Panel" = "203.0.113.10" }`. Its node_exporter is scraped at this address, and hosts on this IP find their node |
| `metrics_url` and login | optional, exact traffic from the panel's `/metrics` (see below) |
| `[panel.telegram]` | the panel's bot, chat and topic |

Shared sections:

- `[schedule]` — time of GeoCheck and the report (UTC);
- `[checks]` — interval, number of attempts, the host check address (`url_xray`), the port for probes from Russia (`ru_port`, 9116);
- `[[check]]` — route checks, one block per check (see below);
- `[alerts]` — thresholds for "clients vanished", "panel is slow / uses too much memory", the outbound list and how often to remind (`repeat_minutes`);
- `[geocheck]` — which countries to highlight and which services do not use the node's IP (`routed_services`);
- `[report]` — what counts as a short failure in the report and how many minutes the panel API may stay silent;
- `[healthcheck]` — the external watchdog.

After any change run `./apply.sh`: it rebuilds the configs and restarts the containers. Chart history is kept.

**`.env`** — Docker only: ports, domain and the first Grafana login.

**Exact traffic.** The panel API returns traffic already rounded ("12.34 GiB"). That is enough for charts and the report. The "outbound not responding" alert (currently paused) needs exact counters. If the panel is on the same server, point to its `/metrics`:

```toml
metrics_url = "http://127.0.0.1:3001/metrics"   # METRICS_PORT from the panel's .env
metrics_user = "…"                               # METRICS_USER
metrics_password = "…"                           # METRICS_PASS
```

For panels without `metrics_url` this alert simply never fires.

**Identical hosts in different panels** (same protocol, server, port, transport and Reality key; UUID, SNI, fingerprint and name may differ — e.g. panels share nodes through a UUID mapper) are checked once. The result counts for every panel that has the host, and a failure arrives in each chat once, from the panel that owns the node (found by the host's IP among the nodes of all panels, or by `host_exit`). `rwmon links` shows which hosts are checked together.

**Exact traffic for a panel on another server.** Expose its `/metrics` through nginx on the panel's own domain, on a secret path and with a password:

```nginx
location /secret-path/metrics {
    proxy_pass http://127.0.0.1:3001/metrics;   # METRICS_PORT from the panel's .env
}
```

```toml
metrics_url = "https://panel.example.com/secret-path/metrics"
metrics_user = "…"        # METRICS_USER — the password is checked by the panel itself
metrics_password = "…"    # METRICS_PASS
```

**Where messages go:**

- all alerts and the daily report — to all chats: each panel may have its own admin, but seeing the state of every server is useful to all of them;
- a host shared by several panels gives one message per chat, not one from each panel. The message names the panel that owns the node.

If two panels share a chat, a message arrives there once.
