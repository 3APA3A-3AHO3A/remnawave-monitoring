# Installation

You need:

- a server with Ubuntu or Debian; the panel's own server is fine. It needs about 700 MB of free memory and 5 GB of disk space; both amd64 and arm64 work;
- a Remnawave panel 3.3 or newer;
- Telegram.

## Quick installation

```bash
curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash
```

The script installs Docker if it is missing (it asks first) and starts a wizard. The wizard speaks Russian; it asks for:

1. **Panel address and API token.** It shows the list of permissions to tick and checks each one right away. If the panel is on the same server, the address is found automatically.
2. **A panel user name** the hosts are checked as. Create a separate one, e.g. `monitoring`: no traffic limit, no expiry, in all squads whose hosts should be checked.
3. **A Telegram bot token.** Create a new bot with [@BotFather](https://t.me/BotFather). You do not need to look up the chat ID: message the bot and the wizard finds the chat.
4. **Whether to collect metrics from node servers.** You can answer "no" and enable it [later](nodes.md).

Answer yes/no questions with `y` or `n`. The script then writes the config, starts the containers and shows a check. At the end it prints how to open the charts, the login and the password. The first results show up in 5–10 minutes.

The wizard changes nothing in the panel, it only reads. Installation folder: `/opt/remnawave-monitoring`.

> Want to look inside first? Download the repository and run `sudo ./install.sh` from its folder.

## One more panel

```bash
cd /opt/remnawave-monitoring
sudo ./install.sh --add-panel
```

One installation handles any number of panels. To answer all the questions again, run `sudo ./install.sh --configure`: the previous `config.toml` is kept next to the new one with a date in its name.

## Preparing the panel in detail

1. **API token.** Panel → Settings → API tokens. Read permissions only:
   - Users: Get user by username — the service user the checks run as;
   - Subscriptions: Get Raw Subscription by Short UUID — host tags: which hosts to check;
   - Nodes: Get nodes — nodes, their countries and status;
   - Hosts: Get hosts and Config Profiles: Get config profiles — a host's node and inbound port: hosts behind a relay or CDN are also checked on the node directly, route checks pick hosts by profile name (`profiles`). Without them hosts are checked only through the entry, and `profiles` take UUIDs;
   - Config Profiles: Get computed config profile by uuid — remote proxy outbounds (SOCKS/HTTP) from the profiles, for the "Proxy not responding" check. Without it this check stays silent, and the reporter log names the missing permission;
   - Connections: Request Geocheck for Node, Get Geocheck for Node by Job ID — GeoCheck;
   - System: Get Stats, Get Nodes Metrics, Get Stats Digest — users, node clients and traffic, the report; Get Remnawave Information, Get Remnawave Health — version and health of the panel itself.
2. **A service user**, e.g. `monitoring`:
   - no traffic limit and no expiry date;
   - in the squads that contain the hosts to check;
   - if HWID is enabled in the panel — with room for one device: monitoring fetches the subscription as device `rwmon-<panel id>`.

   Monitoring takes the hosts from this user's subscription in **Xray JSON** format — the same way apps get it, with host mappers applied. So the hosts to check must be visible and not excluded from the "Xray JSON" type. Base64 is not needed for monitoring.
3. **Tags on the hosts** — optional. With `host_tag = "*"` all hosts of the user are checked except balancers. With `host_tag = "MONITORING"` only tagged ones:
   - `MONITORING` — the host check (from Russia, through the entry, on the node) and the route checks that apply to the host: one direct host per node;
   - `MONITORING_LITE` — only the host check, no route checks. Good for hosts with a traffic limit (LTE, CDN chains): 5–15 KB per check, 50–130 MB per month. The tag name is set in `host_tag_lite`.
   - `MONITORING_NO_<ID>` (e.g. `MONITORING_NO_PSIPHON`) — added **next to** `MONITORING`, removes one route check from a host that does not need it although its node's profile assigns it. The tag name is the check's `skip_tag`. Picking hosts by profile is usually easier (see [Route checks](route-checks.md)).

   Do not tag balancers and "auto-select" hosts.
4. **Node routing.** The checks go through the node's real Xray config:
   - the host check opens `https://www.google.com/generate_204` (`url_xray` in `[checks]`), this address must go to `DIRECT`;
   - a route check opens its own `url` — any address your routing already sends to the right exit and that replies with an IP (e.g. `https://icanhazip.com` from `geosite:category-ip-geo-detect` for WARP). If there is no such address, add a rule on the node — e.g. for Psiphon **above** the WARP rule:
     ```json
     { "domain": ["domain:ip-api.com"], "outboundTag": "psiphon-out" }
     ```

## Manual installation

```bash
git clone https://github.com/3APA3A-3AHO3A/remnawave-monitoring.git /opt/remnawave-monitoring
cd /opt/remnawave-monitoring
cp .env.example .env && chmod 600 .env                       # Grafana login and password
cp config.example.toml config.toml && chmod 600 config.toml  # panel and Telegram
nano .env
nano config.toml
./apply.sh
docker compose exec reporter python -m rwmon check
```

Put passwords containing `$` in single quotes in `.env`: `GRAFANA_ADMIN_PASSWORD='pa$$word'`.

## What next

- [Configuration](configuration.md): what else can be enabled.
- [Access to Grafana](dashboard.md#access-to-grafana): over SSH or on your own domain.
- [Troubleshooting](troubleshooting.md).
