# Check from Russia

A host works if it opens for a client in Russia. That is what is checked: **probes** run on servers in Russia (the `probe/` folder) and connect to every host like a client app does — at the subscription address (relay, CDN, node), with the same protocol, Hysteria2 over UDP included — and open a page. The monitoring server checks the same hosts in two ways — **through the entry** (the subscription address) and **directly on the node** — and uses these three results to explain where it broke.

**Host verdict** (the "Hosts" table in Grafana, the "Host is down" alert after two checks in a row):

| Verdict | From Russia | Through the entry | On the node |
|---|---|---|---|
| works | opens from at least one probe | — | — |
| blocked in Russia? | opens from none | opens | opens |
| broken entry (relay, CDN) | does not open | does not open | opens |
| node not responding | — | — | does not open |
| entry or blocking | does not open | cannot be checked from abroad* | opens |

\* An entry that has not opened from the monitoring server even once in 30 days (for example, a relay that UDP from abroad does not reach) cannot tell a failure from a block — the verdict says so.

- Hosts that lead to the probe's own server (nodes in Russia that host probes) are not checked from Russia: the monitoring server checks them.
- If probes are silent, the verdict uses those that are connected, and if all are silent — the monitoring server only. That fires the "Probe from Russia is silent" alert.
- "Through the entry" is only needed for hosts whose entry is not the node itself. Node and port come from the panel: the host's node and its inbound port; an inbound without encryption (behind nginx or a CDN) cannot be reached directly — such hosts are checked through the entry only. The token needs the right to read hosts and config profiles.
- Probes also check the websites from `[[site]]` (the "from Russia" column).
- A probe sits in a data center: mobile whitelists and the behaviour of specific operators cannot be checked this way.

**Installing a probe.** You need a server in Russia with Docker (a Russian node will do). First open port 9116 on the monitoring server for the probe's IP:

```bash
sudo ufw allow from <probe IP> to any port 9116 proto tcp comment 'rwmon probe'
```

On the probe server:

```bash
git clone https://github.com/3APA3A-3AHO3A/remnawave-monitoring.git /opt/rwmon-probe
cd /opt/rwmon-probe/probe
sudo ./install.sh <monitoring server IP>
```

The script creates the probe's certificate and password, remembers the monitoring server's certificate key (the probe talks only to it), reserves the check ports (41000–41999), downloads the checker image (or builds it on the spot), starts the containers and opens port 9115 only for the monitoring IP. At the end it prints a `[[probe]]` block — paste it into the monitoring's `config.toml` and run `./apply.sh`. The certificate key the probe sees must match the "certificate" line of `rwmon check`. The `ca` line in the block is the probe's own certificate: Prometheus on the monitoring server uses it to make sure it talks to this very probe, so the probe password never goes to an impostor. Without `ca` (probes before 3.7.0) the probe is scraped without verification, and `rwmon check` says so.

How it works: once a minute the probe's agent takes the host list from the monitoring and sends its check results (HTTPS, the probe's password). The monitoring's Prometheus calls the probe only for websites (blackbox exporter).

- Probe log: `cd /opt/rwmon-probe/probe && docker compose logs -f agent checker`.
- Update a probe: `cd /opt/rwmon-probe && git pull && cd probe && sudo ./install.sh <monitoring server IP>`. The ports and your own lines in `.env` stay as they were.
- There can be several probes — the more different networks, the fewer false alarms.
