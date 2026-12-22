# Updating and commands

```bash
cd /opt/remnawave-monitoring     # or the folder you installed it to
sudo ./install.sh
```

The script downloads the new version and restarts the containers. `config.toml`, `.env` and chart history stay. The same by hand: `git pull && ./apply.sh`.

Ready-made images are downloaded from `ghcr.io`; their version matches the project version. If the download fails, `apply.sh` builds them on the server from source. To build them yourself without downloading: `sudo ./install.sh --build` or `./apply.sh --build`.

## Rolling back

```bash
sudo ./install.sh --version 3.13.0     # any version from the releases page
```

The settings and chart history stay. Images of the previous version are kept on the server, so rolling back to it takes about a minute. Versions before 3.13.0 are built on the server. To return to the latest one: `sudo ./install.sh`, or from versions before 3.13.0: `curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash`.

## Commands

```bash
docker compose exec reporter python -m rwmon check              # check the configuration
docker compose exec reporter python -m rwmon links              # which hosts get which checks
docker compose exec reporter python -m rwmon migrate-checks     # [[check]] blocks for the current checks
docker compose exec reporter python -m rwmon report --dry-run   # show the report without sending
docker compose exec reporter python -m rwmon report             # send the report now
docker compose exec reporter python -m rwmon geocheck --send    # GeoCheck + report now

docker compose logs -f reporter                                 # log
docker compose logs -f checker                                  # check log, lines tagged [check id]
git pull && ./apply.sh                                          # update
```

Probes from Russia are updated separately — see [Check from Russia](probes.md).

What changed in a new version — see [`CHANGELOG.md`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/CHANGELOG.md) (in Russian) and the [releases](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/releases) page.

If the containers were started after the report time, today's GeoCheck and report run right after startup. After that — daily on schedule.

## Disk space

- **Prometheus history** is kept for 90 days (`PROMETHEUS_RETENTION`) and no more than 2 GB (`PROMETHEUS_RETENTION_SIZE`) — whichever comes first. Usually it is a few hundred MB.
- **Container logs** — no more than 30 MB per container (3 files of 10 MB), old ones are removed automatically.
- **GeoCheck** keeps 60 days of history and one image per node.
- **Images.** `./apply.sh` keeps the current and the previous version and removes older ones. If the images were built on the server, there is also the Docker build cache. Check it: `docker system df`, clean cache older than a week: `docker builder prune -f --filter until=168h`.

## Migrating from the single-panel version

All settings used to live in `.env`. The `migrate` command moves them to `config.toml`, including access to the panel's `/metrics`:

```bash
cd /opt/remnawave-monitoring     # your folder
cp .env .env.bak
git pull
docker run --rm --env-file .env ghcr.io/3apa3a-3aho3a/rwmon-reporter:latest migrate > config.toml
chmod 600 config.toml
nano config.toml        # review; add a second panel if needed
./apply.sh
```

After that `.env` only needs the lines from [`.env.example`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/.env.example). The rest can be removed.
