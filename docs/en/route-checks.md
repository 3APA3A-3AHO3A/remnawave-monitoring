# Route checks

The built-in host check: does the host accept a client and let it out to the internet (from Russia, through the entry, on the node; see [Check from Russia](probes.md)). Everything else — where the traffic must go — is described by `[[check]]` blocks in `config.toml`. Some have WARP and Psiphon, some a cascade through a Moscow node to the USA, some nothing at all: then there are no blocks.

```toml
[[check]]
id = "warp"                       # Latin: label, process name, exclusion tag MONITORING_NO_WARP
title = "WARP"                    # how to name it in alerts and on the dashboard
url = "https://icanhazip.com"     # an address the node routing sends to WARP and that replies with an IP
egress_asn = [13335]              # the exit must be in the Cloudflare network
profiles = ["Default", "CDN"]              # node profiles whose hosts to check

[[check]]
id = "psiphon"
title = "Psiphon"
url = "http://ip-api.com/line/?fields=query"
egress = "other"                  # exit not from the node IP
profiles = ["Default"]
alert = "Psiphon does not work through the node: services routed through it do not open."

[[check]]
id = "usa"
title = "Cascade to the USA"
url = "https://icanhazip.com"
egress_country = ["US"]
hosts = ["🇺🇸 USA"]                # one host by name instead of a profile
```

| Field | What it is |
|---|---|
| `id`, `title` | a Latin id (up to 20 characters) and a caption. The block order is the column order on the dashboard |
| `url` | what to open through the host. For `egress*` the address must reply with an IP — like `icanhazip.com` or `ip-api.com/line/?fields=query` |
| `egress` | `"other"` — exit not from the node IP (catches "the exit is down, the traffic went out directly"); `"node"` — exit from the node IP; not set — it is enough that the page opened |
| `egress_country`, `egress_asn` | exit countries (ISO) and networks (AS numbers). Found with the free [DB-IP Lite](https://db-ip.com) database (CC BY 4.0), which reporter downloads into `data/geoip` once a month |
| `profiles` | node config profiles (name or UUID): hosts that lead to nodes of these profiles are checked. The node is found by the host IP or by `host_exit`. A new node of the profile is picked up automatically |
| `hosts` | host names — in addition to profiles or instead of them |
| `skip_tag` | a tag that removes the check from a host; `MONITORING_NO_<ID>` by default |
| `alert` | the alert explanation (visible in Grafana, in the rule card) |

Without `profiles` and `hosts` a check runs on every host with `MONITORING`. Light hosts (`MONITORING_LITE`) do not get route checks. Up to 8 checks; each gets its own xray-checker process, dashboard column, report line and alerts. After a change — `./apply.sh`.

**Moving from 1.x.** Without `[[check]]` blocks, and with `url_warp` or `url_psiphon` still in the config, the old WARP and Psiphon checks from `url_warp` / `url_psiphon` keep working with `egress = "other"` and the `MONITORING_NO_WARP` / `MONITORING_NO_PSIPHON` tags — as in 1.x, the config does not have to change. Ready-made blocks for your current checks:

```bash
docker compose exec reporter python -m rwmon migrate-checks
```

Paste them into `config.toml`, optionally replace the exclusion tags with `profiles`, and run `./apply.sh`.
