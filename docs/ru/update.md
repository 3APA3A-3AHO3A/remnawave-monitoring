# Обновление и команды

```bash
cd /opt/remnawave-monitoring     # или папка, куда вы его поставили
sudo ./install.sh
```

Скрипт скачивает новую версию и перезапускает контейнеры. `config.toml`, `.env` и история графиков остаются. То же вручную: `git pull && ./apply.sh`.

Готовые образы скачиваются с `ghcr.io`, их версия совпадает с версией проекта. Если скачать не вышло, `apply.sh` соберёт их на сервере из исходников. Собрать самому, ничего не скачивая: `sudo ./install.sh --build` или `./apply.sh --build`.

## Откат на прежнюю версию

```bash
sudo ./install.sh --version 3.13.0     # любая версия со страницы релизов
```

Настройки и история графиков остаются. Образы прошлой версии хранятся на сервере, поэтому откат на неё занимает около минуты. Версии до 3.13.0 собираются на сервере. Вернуться на последнюю: `sudo ./install.sh`, а с версий до 3.13.0 — `curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash`.

## Команды

```bash
docker compose exec reporter python -m rwmon check              # проверить настройки
docker compose exec reporter python -m rwmon links              # какие хосты чем проверяются
docker compose exec reporter python -m rwmon migrate-checks     # блоки [[check]] для нынешних проверок
docker compose exec reporter python -m rwmon report --dry-run   # показать сводку, не отправляя
docker compose exec reporter python -m rwmon report             # отправить сводку сейчас
docker compose exec reporter python -m rwmon geocheck --send    # GeoCheck + сводка сейчас
docker compose exec reporter python -m rwmon rkn                # проверить блокировки РФ сейчас
docker compose exec reporter python -m rwmon scan <IP или домен> # сканеры cheburcheck по одному адресу

docker compose logs -f reporter                                 # журнал
docker compose logs -f checker                                  # журнал проверок, строки помечены [id проверки]
git pull && ./apply.sh                                          # обновить
```

Пробы из РФ обновляются отдельно — см. [Проверка из РФ](probes.md).

Что изменилось в новой версии — в [`CHANGELOG.md`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/CHANGELOG.md) и на странице [релизов](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/releases).

Если контейнер запустили позже времени сводки, сегодняшние GeoCheck и сводка выполнятся сразу после старта. Дальше — каждый день по расписанию.

## Место на диске

- **История Prometheus** хранится 90 дней (`PROMETHEUS_RETENTION`) и не больше 2 ГБ (`PROMETHEUS_RETENTION_SIZE`) — что наступит раньше. Обычно это несколько сотен МБ.
- **Журналы контейнеров** — не больше 30 МБ на контейнер (3 файла по 10 МБ), старые удаляются сами.
- **GeoCheck** хранит историю за 60 дней и по одной картинке на ноду.
- **Образы.** `./apply.sh` оставляет нынешнюю и прошлую версии, более старые убирает. Если образы собирались на сервере, остаётся ещё кэш сборки Docker. Посмотреть: `docker system df`, почистить кэш старше недели: `docker builder prune -f --filter until=168h`.

## Переход с версии для одной панели

Раньше все настройки лежали в `.env`. Команда `migrate` переносит их в `config.toml`, в том числе доступ к `/metrics` панели:

```bash
cd /opt/remnawave-monitoring     # ваша папка
cp .env .env.bak
git pull
docker run --rm --env-file .env ghcr.io/3apa3a-3aho3a/rwmon-reporter:latest migrate > config.toml
chmod 600 config.toml
nano config.toml        # проверить; добавить вторую панель, если нужно
./apply.sh
```

После этого в `.env` нужны только строки из [`.env.example`](https://github.com/3APA3A-3AHO3A/remnawave-monitoring/blob/main/.env.example). Остальные можно убрать.
