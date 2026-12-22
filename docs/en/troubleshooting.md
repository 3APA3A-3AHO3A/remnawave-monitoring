# Troubleshooting

Start with the check. It names what is wrong (output is in Russian):

```bash
cd /opt/remnawave-monitoring
docker compose exec reporter python -m rwmon check
```

| What you see | What it means and what to do |
|---|---|
| `HTTP 401` for a panel | the token is wrong or deleted. Create a new one, put it in `config.toml`, run `./apply.sh` |
| `HTTP 403` for a panel | the token lacks a permission. The list is in [Installation](install.md#preparing-the-panel-in-detail) |
| `нет ответа` (no answer) for a panel | check `api_url`. For a panel on the same server it is `http://127.0.0.1:3000` |
| `неожиданный ответ панели` (unexpected answer) | something other than the API answers there. The panel is often protected with a cookie: add `headers = { "Cookie" = "key=value" }` to `[[panel]]` |
| 0 hosts | the user is not in the right squads, is disabled, has no free device slot, or the hosts lack the tag from `host_tag` |
| `проверки хостов: 0 результатов` (0 check results) | the first ones show up 5–10 minutes after the start. If it takes longer, see `docker compose logs checker` |
| check ports are taken | `check` prints a ready command. `install.sh` does this itself |
| no messages arrive | the bot must be in the chat. If it has a webhook or another service listens to it, the buttons will not work: create a separate bot |
| the "node metrics missing" alert | port 9100 on the node is closed to the monitoring server, or the script was not run on the node: [Node servers](nodes.md) |
| Grafana rejects the password | the values in `.env` apply only to the first start. Reset: `docker compose exec grafana grafana cli admin reset-admin-password NEW` |
| `Не удалось скачать …, собираю на этом сервере` (cannot download, building here) | the server could not reach `ghcr.io`. The build takes 3–10 minutes and needs about 1.5 GB of free memory including swap. Check access: `curl -I https://ghcr.io/v2/` (a 401 answer is fine) |
| the build stopped, the log says `killed` | not enough memory. Allow access to `ghcr.io` or add swap and run `./install.sh` again |
| `port is already allocated`, `address already in use` | another program holds the port. Change `GRAFANA_PORT`, `PROMETHEUS_PORT` or `REPORTER_PORT` in `.env`, then run `./apply.sh` |

Logs:

```bash
docker compose ps -a
docker compose logs --tail 50 config      # an error in config.toml
docker compose logs --tail 50 reporter
docker compose logs --tail 50 checker
```

Still stuck? Open an [issue](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/issues) with the output of `check`. Remove any addresses and names you do not want to show. Do not send `config.toml` or `.env`: they contain tokens.
