# Remnawave monitoring: overview

Watches [Remnawave](https://docs.rw) panels, nodes and hosts: Grafana charts, failure messages and a daily report in Telegram. Telegram messages, the setup wizard and the dashboard are in Russian. Start with the [installation](install.md); the other pages are there when you need them.

## How it works

```mermaid
flowchart LR
    P["Remnawave panels<br/>API with a token"] --> R["<b>reporter</b><br/>metrics · host list<br/>GeoCheck · report"]
    B["Probes in Russia, every 5 min<br/>xray-checker"] -- "as a client in Russia" --> N["Nodes<br/>Xray"]
    X["xray-checker, every 5 min<br/>entry · node · [[check]]"] -- "as an ordinary client" --> N
    B -- "results, HTTPS" --> R
    R --> M["Prometheus<br/>90 days"]
    X --> M
    M --> G["Grafana<br/>dashboard · alerts"]
    G --> T["Telegram"]
    R -- "report" --> T
```

Everything starts with a single `docker compose` and listens on `127.0.0.1` only: the `config` container builds the Prometheus, Grafana and checker configs from `config.toml`, Grafana is exposed through nginx. The only port open to the outside is the one for probes from Russia (9116, HTTPS with the probe's password) — if there are probes. Probes are installed separately, from the `probe/` folder.

- `reporter` gets all panel data through the API with a token, so a second panel needs neither its own domain nor access to its `/metrics`.
- Host checks are done by [xray-checker](https://github.com/kutovoys/xray-checker). Its image is v1.3.1 with six small patches (see [`checker/Dockerfile`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/checker/Dockerfile)):
  - Hysteria2 with Salamander `packetSize` support;
  - Hysteria2 `keepAlivePeriod`: the check keeps the connection alive the same way a client does, so it does not drop after a pause;
  - retries: a single random failure (e.g. a dropped WARP connection) is not counted as an outage;
  - any change of a host in the panel is picked up on its own, without a restart: a rename as well as transport and masking (finalmask — salamander `packetSize`, port hopping; sni, path, xhttp extra). xray-checker compares the new subscription with the old one by the whole host config, not only by address, port and UUID. On the monitoring server — within ~15 minutes (reporter refreshes the host list every 10 minutes, xray-checker re-reads it every 5), sooner than the “Hosts are not checked” alert fires (20 minutes); on the probes in Russia — within a couple of minutes;
  - the exit IP and the failure reason in metrics (`xray_proxy_exit_ip`, `xray_proxy_error_code`): the IP shows that a request went out directly, bypassing WARP or Psiphon, and the reason (timeout, closed connection, refused, TLS, DNS) goes into the alert message;
  - an adapter to the new libxray API — to build with current xray-core and libraries free of known vulnerabilities.
- GeoCheck is run by the panel itself on every node, just like the GeoCheck button in a node card.
- `reporter` is written in Python with no external dependencies.

**Traffic.**

- A check is just a connection setup and a tiny response: about 30 MB per host per month at one check every 5 minutes. A host is checked from every probe in Russia, from the monitoring server on the node (hosts behind a relay or CDN — also through the entry) and by route checks: a regular host with two probes and WARP + Psiphon comes to about 150 MB per month.
- GeoCheck once a day takes a few MB per node; that traffic is spent by the node itself.
