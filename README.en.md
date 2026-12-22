<p align="center">
  <img src="docs/banner.en.svg" alt="remnawave-monitoring — Remnawave node monitoring: Grafana, alerts and a daily Telegram report" width="100%">
</p>

<p align="center">
  <a href="https://github.com/3APA3A-3AHO3A/remnawave-monitoring/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/3APA3A-3AHO3A/remnawave-monitoring?label=release&color=1f6feb"></a>
  <a href="https://github.com/3APA3A-3AHO3A/remnawave-monitoring/actions/workflows/tests.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/3APA3A-3AHO3A/remnawave-monitoring/tests.yml?branch=main&label=tests"></a>
  <a href="https://github.com/remnawave"><img alt="Remnawave" src="https://img.shields.io/badge/Remnawave-3.3%2B-0e8a9e"></a>
  <img alt="Python" src="https://img.shields.io/badge/reporter-Python%203.13%2C%20no%20dependencies-3776ab">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/3APA3A-3AHO3A/remnawave-monitoring?color=6e7681"></a>
</p>

<p align="center">
  <a href="docs/en/install.md">🚀 Install</a> &nbsp;·&nbsp; <a href="https://rw-tools.gitbook.io/remnawave-monitoring/en/">📖 Documentation</a> &nbsp;·&nbsp; <a href="docs/en/troubleshooting.md">🛠 Troubleshooting</a> &nbsp;·&nbsp; <a href="README.md">🇷🇺 Русский</a>
</p>

Monitoring for [Remnawave](https://docs.rw) administrators. It watches panels, nodes and hosts, draws charts in Grafana and writes to Telegram when something breaks and when it recovers. The wizard, the messages and the dashboard are in Russian.

<p align="center">
  <img src="docs/demo.svg" alt="Telegram alert example (in Russian): a host is down (node not responding), then a recovery message 6 minutes later" width="100%">
</p>

## Features

- **Failure messages** with the reason: a node, an entry or a panel is not responding, a node is overloaded, a certificate is about to expire. Each message has "mute" and "details" buttons.
- **Grafana dashboard**: what is down right now, all hosts and nodes, users, traffic, 90 days of history.
- **Daily report** in Telegram: failures of the day, users and traffic per panel.
- **Real checks**: it connects to hosts as an ordinary client instead of just pinging the server.
- **Several panels** in one installation.
- **Optional**: node server metrics, website checks, availability checks from another network, route checks.

## Quick start

You need a server with Ubuntu or Debian (the panel's own server is fine), Remnawave 3.3 or newer and 5 minutes.

```bash
curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash
```

The wizard asks for the panel address, an API token and a Telegram bot, checks every answer and starts everything. No files to edit. [More about installation](docs/en/install.md)

Update:

```bash
cd /opt/remnawave-monitoring && sudo ./install.sh
```

## What it does to your servers

- It reads panel data through the API with a token you issue yourself. It does not change panel settings.
- By default it installs nothing on the nodes. Node server metrics are enabled separately, with [one command per node](docs/en/nodes.md).
- All services listen on `127.0.0.1` only. Tokens stay in `config.toml` on your server, readable only by its owner.

## Documentation

Easier to read on the site, with a menu and search: **[rw-tools.gitbook.io/remnawave-monitoring/en](https://rw-tools.gitbook.io/remnawave-monitoring/en/)**. The same pages in the repository:

| Page | About |
|---|---|
| [Overview](docs/en/README.md) | what it consists of and how much traffic it uses |
| [Installation](docs/en/install.md) | wizard, second panel, manual setup, token permissions |
| [Configuration](docs/en/configuration.md) | every field of `config.toml` and `.env` |
| [Alerts and the daily report](docs/en/alerts.md) | what it reports, bot buttons, daily report |
| [Grafana dashboard](docs/en/dashboard.md) | what it shows and how to open it |
| [Node servers](docs/en/nodes.md) | disk, memory, connections, exits and proxies |
| [Route checks](docs/en/route-checks.md) | traffic leaves through the right exit |
| [Websites and the external watchdog](docs/en/sites.md) | website availability, certificates, Healthchecks.io |
| [Check from Russia](docs/en/probes.md) | host availability from a server in Russia |
| [Checking addresses against lists](docs/en/address-lists.md) | whether IPs and domains are in public lists |
| [Troubleshooting](docs/en/troubleshooting.md) | common errors and fixes |
| [Updating and commands](docs/en/update.md) | updating, commands, disk space |
| [Development](docs/en/development.md) | tests, build, releases |

What's new: [CHANGELOG.md](CHANGELOG.md). License: [MIT](LICENSE).
