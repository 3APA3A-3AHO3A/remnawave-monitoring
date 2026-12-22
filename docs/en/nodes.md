# Node servers

The panel API does not show everything: no disk, swap or kernel connection table (conntrack). If [node_exporter](https://github.com/prometheus/node_exporter) runs on the nodes, the monitoring collects these metrics itself.

1. Run one command on every node (Ubuntu or Debian):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/node/install.sh | sudo bash -s -- --monitor-ip <monitoring server IP>
   ```
2. In `config.toml`:
   ```toml
   [node_exporter]
   port = 9100
   ```
3. `./apply.sh`.

### What gets installed on a node

| What | Why |
|---|---|
| the `prometheus-node-exporter` package | serves disk, memory, CPU and connection metrics on port 9100 |
| a ufw rule | port 9100 is open only to the monitoring server. If ufw is off, the script says so: close the port in your own firewall |
| `/usr/local/sbin/rwmon-egress` and `/etc/cron.d/rwmon-egress` | checks the node's exits and Xray memory once a minute |
| `/etc/cron.d/rwmon-geodata` | writes the age of `geoip.dat` and `geosite.dat` every 15 minutes; installed only if those files exist |
| `/etc/default/rwmon-node` | ports and folder for these scripts |

The script does not change the panel, Xray or its settings. Running it again updates the scripts and keeps the ports you set before.

| Option | What it is |
|---|---|
| `--monitor-ip IP` | who may reach port 9100 |
| `--warp-port N` | warp-cli SOCKS port on the node, 6000 by default |
| `--psiphon-port N` | Psiphon SOCKS port on the node, 1080 by default |
| `--geo-dir /path` | folder with `geoip.dat` and `geosite.dat`, `/opt/remnanode/geodata` by default |
| `--no-firewall` | leave ufw alone |
| `--uninstall` | remove the scripts and cron jobs |

### How it works

- The monitoring learns which nodes to scrape from the panels (node address) — a new node shows up on the charts by itself. Nodes with an internal address (a node on the panel server itself) are skipped; a node in two panels is scraped once.
- Only what the charts need is stored: CPU, memory, swap, the root partition, conntrack, network, disk I/O, uptime — a few hundred series per node.
- The dashboard gets a collapsed "Node servers" block: a table (metrics available, CPU, RAM, Swap, disk and free space, conntrack, disk I/O, time since reboot) and charts with a 90% line. The "Panel" and "Node" selectors apply.
- Alerts: "Node metrics missing" (node_exporter silent for 10 minutes) and "Geo databases not updating"; exits — see [Exits and proxies](#exits-and-proxies).

## Exits and proxies

The host check and `[[check]]` look at the client's whole path: did the address open through the host. When a rule leads to a balancer with a fallback exit, the failure of one exit is invisible that way. So every exit is also checked on its own.

**Exits on nodes** (WARP via the `warp` interface, warp-cli SOCKS on 6000, Psiphon SOCKS on 1080). They listen on the node only, so a cron job on the node checks them; `node/install.sh` installs it (see above). Once a minute it opens Cloudflare trace through every exit the node has, and directly. The result — up or not, exit IP and country, `warp=on`, latency — goes to node_exporter. Needs `[node_exporter]`.

- "Exit down on node" — the exit has not answered for 3 minutes while the node reaches the internet directly. If direct fails too, it is not about the exit, and there is no alert.
- "WARP not via Cloudflare" — WARP answers, but the traffic bypasses Cloudflare.
- The dashboard has an "Exits and proxies" block: a row per exit of each node.

**Remote proxies** (`proxy-us`, `proxy-eu` and other SOCKS/HTTP outbounds with a public address). reporter takes them from the computed config of every profile that has nodes attached, and connects to them once a minute with the same credentials the nodes use. The same proxy in different profiles and panels is checked once. A new proxy in a profile is picked up on its own.

```toml
[proxies]
enabled = true
interval = 60
exclude = []      # tags or "address:port" — e.g. a proxy that only accepts node IPs
```

- Proxy credentials live only in reporter's memory: they never reach metrics, logs or disk.
- A proxy that only accepts node IPs shows "wrong credentials or refused" from the monitoring server — add it to `exclude` or allow the monitoring IP.

## Gemini through hosts

Google may refuse an exit IP even though the gemini.google.com page opens from it, so a plain "the site opened" check misses it. Every half hour reporter sends Gemini a short message without an account through every tagged host, the same way a client does, and looks at the answer.

```toml
[gemini]
interval_minutes = 30
exclude = []      # names of hosts to skip
```

- Without the `[gemini]` block the check is off.
- After a failure the host is checked again in 5 minutes. The alert fires after two refusals or three failures in a row; the recovery message comes after the first answer.
- A captcha on the anonymous message only, or an unknown answer, is shown on the dashboard as "unclear": Gemini may still work for signed-in clients, so there is no alert.
- At most two hosts are checked at once, so that frequent requests from one exit do not trigger a captcha. One check is under 200 KB.
- The dashboard has a "Gemini through hosts" table in the "Exits and proxies" block. Ask right now: `rwmon gemini` or `rwmon gemini <part of the host name>`.
