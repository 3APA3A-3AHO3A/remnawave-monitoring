# Russian blocklists

Every few hours (every 6 by default) the monitoring checks via the open service [cheburcheck.ru](https://cheburcheck.ru) ([source](https://github.com/LowderPlay/cheburcheck)) whether any of these are on Russian blocklists:

- IPs of all nodes of all panels (except disabled ones and `exclude_nodes`; private addresses are skipped);
- IPs from host addresses, when clients use a node address other than the one set in the panel;
- domains clients connect to: addresses and SNI of checked hosts;
- websites from `[[site]]` and anything listed in `extra`.

```toml
[rkn]
interval_hours = 6          # how often; 1 to 168
extra = ["example.com"]     # more domains or IPs on top of those found automatically
exclude = ["Node 7"]        # skip: IPs, domains or node names (known things you need no alert for)
```

- Matching uses the RKN registry, blocked subnets and CDN lists (antifilter and others) — an unofficial source, results may differ.
- A match fires the "Russian blocklist: address listed" alert with the reason: "domain in the RKN registry", "subnet listed: …", "IP in a blocked CDN network: …". The daily report gets a "🚫 Блокировки РФ" block.
- A domain that merely sits behind a blocked CDN (e.g. Cloudflare) is not an alert: with Reality the domain is only in SNI and clients connect to the node IP. Such domains get one line in the report. A node IP inside a blocked CDN network is an alert — clients connect to exactly that IP.
- On a 429 response the monitoring waits and retries; requests are 4 seconds apart.
- Only IPs and domains are sent to cheburcheck.ru — no keys, subscription links or tokens. The service states a limit of 30 checks a minute; the monitoring makes at most 15.
- Check now: `docker compose exec reporter python -m rwmon rkn`.

**Scanners inside Russian operators' networks.** The lists say whether an address is in the registry; cheburcheck scanners say whether it actually opens: each one sits in one ISP's network (MTS, Rostelecom, Ufanet…) and returns a verdict: opens, TSPU block, SNI block, DNS spoofing. The "CDN block (16–20)" verdict is not a block of the address: the address itself opens at that ISP, but connections to foreign CDNs are cut after the first 16–20 KB. It raises no alert; the dashboard and the report show it as a note, "CDN 16–20 KB at N". An API token is required; cheburcheck.ru issues it on request:

```toml
[rkn]
token = "…"                  # cheburcheck API token; without it, lists only
probe_interval_minutes = 30  # how often the next address is checked, minutes; 5 to 720
```

- Same addresses as for the lists. They are checked one at a time, round-robin: each time the one checked longest ago. At 30 minutes a round of 40 addresses takes less than a day.
- Out of turn: as soon as a host stops opening from Russia (the "blocked in Russia?" or "entry broken or blocked" verdict), its node and entry IPs go to the scanners right away, without waiting for the round — you see whether and how operators block it. An address scanned less than 3 hours ago is not rechecked: cheburcheck keeps a measurement that long and would return the same answer.
- Checks spend no credits, but the request rate is limited. On a 429 the pause doubles (up to 6 hours) until the service answers again; on a rejected token the monitoring logs it and waits 6 hours.
- A block counts when at least two scanners see it: a single verdict can be wrong. Then the "Russian blocklist: scanners see a block" alert fires with the kind of block; which ISPs — in the daily report ("📡 Сканеры в сетях РФ") and in the "Блокировки РКН" table on the dashboard: the scanners' verdict, how many of those that answered open or block it, when it was checked and which ISPs block it.
- A domain that hosts use only as SNI: if an ISP cannot open its website's IP, that is a note, not an alert — clients connect to the node IP. SNI blocks and DNS spoofing still alert. To check such a domain as a regular address, add it to `extra`.
- The token is kept only in `config.toml` and goes only to cheburcheck.ru, in a request header.
- Check an address now: `docker compose exec reporter python -m rwmon scan <IP or domain>`; whether the token is accepted — in `rwmon check`.
