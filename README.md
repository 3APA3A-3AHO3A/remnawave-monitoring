<p align="center">
  <img src="docs/banner.svg" alt="remnawave-monitoring — мониторинг нод Remnawave: Grafana, алерты и сводка в Telegram" width="100%">
</p>

<p align="center">
  <a href="https://github.com/3APA3A-3AHO3A/remnawave-monitoring/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/3APA3A-3AHO3A/remnawave-monitoring?label=release&color=1f6feb"></a>
  <a href="https://github.com/3APA3A-3AHO3A/remnawave-monitoring/actions/workflows/tests.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/3APA3A-3AHO3A/remnawave-monitoring/tests.yml?branch=main&label=tests"></a>
  <a href="https://github.com/remnawave"><img alt="Remnawave" src="https://img.shields.io/badge/Remnawave-3.3%2B-0e8a9e"></a>
  <img alt="Python" src="https://img.shields.io/badge/reporter-Python%203.13%2C%20%D0%B1%D0%B5%D0%B7%20%D0%B7%D0%B0%D0%B2%D0%B8%D1%81%D0%B8%D0%BC%D0%BE%D1%81%D1%82%D0%B5%D0%B9-3776ab">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/3APA3A-3AHO3A/remnawave-monitoring?color=6e7681"></a>
</p>

<p align="center">
  <a href="docs/ru/install.md">🚀 Установка</a> &nbsp;·&nbsp; <a href="https://rw-tools.gitbook.io/remnawave-monitoring/">📖 Документация</a> &nbsp;·&nbsp; <a href="docs/ru/troubleshooting.md">🛠 Если не работает</a> &nbsp;·&nbsp; <a href="README.en.md">🇬🇧 English</a>
</p>

Мониторинг для администраторов [Remnawave](https://docs.rw). Следит за панелями, нодами и хостами, рисует графики в Grafana и пишет в Telegram, когда что-то сломалось и когда починилось.

<p align="center">
  <img src="docs/demo.svg" alt="Пример алерта в Telegram: хост не работает (нода не отвечает) и сообщение о восстановлении через 6 минут" width="100%">
</p>

## Возможности

- **Сообщения о сбоях** с причиной: не отвечает нода, вход или панель, нода перегружена, скоро истекает сертификат. Под сообщением кнопки «тишина» и «подробнее».
- **Дашборд Grafana**: что не работает прямо сейчас, все хосты и ноды, пользователи, трафик, история за 90 дней.
- **Ежедневная сводка** в Telegram: сбои за сутки, пользователи и трафик по каждой панели.
- **Настоящие проверки**: мониторинг подключается к хостам как обычный клиент, а не просто пингует сервер.
- **Несколько панелей** в одной установке.
- **По желанию**: метрики серверов нод, проверка сайтов, проверка доступности из другой сети, проверка маршрутов.

## Быстрый старт

Нужны сервер с Ubuntu или Debian (можно тот же, где панель), Remnawave 3.3 или новее и 5 минут.

```bash
curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash
```

Мастер спросит адрес панели, API-токен и бота Telegram, проверит каждый ответ и всё запустит. Файлы редактировать не нужно. [Подробно об установке](docs/ru/install.md)

Обновить:

```bash
cd /opt/remnawave-monitoring && sudo ./install.sh
```

## Что он делает с вашими серверами

- Данные панели читает через API по токену, который вы выдаёте сами. Настройки панели не меняет.
- На ноды по умолчанию ничего не ставит. Метрики серверов нод включаются отдельно, [одной командой на ноде](docs/ru/nodes.md).
- Все сервисы слушают только `127.0.0.1`. Токены лежат в `config.toml` на вашем сервере, файл читает только владелец.

## Документация

Удобнее читать на сайте, там меню и поиск: **[rw-tools.gitbook.io/remnawave-monitoring](https://rw-tools.gitbook.io/remnawave-monitoring/)**. Те же страницы в репозитории:

| Страница | О чём |
|---|---|
| [Обзор](docs/ru/README.md) | из чего состоит и сколько трафика тратит |
| [Установка](docs/ru/install.md) | мастер, вторая панель, ручная установка, права токена |
| [Настройки](docs/ru/configuration.md) | все поля `config.toml` и `.env` |
| [Алерты и сводка](docs/ru/alerts.md) | о чём пишет, кнопки бота, ежедневная сводка |
| [Дашборд Grafana](docs/ru/dashboard.md) | что на нём есть и как его открыть |
| [Серверы нод](docs/ru/nodes.md) | диск, память, соединения, выходы и прокси |
| [Проверки маршрутов](docs/ru/route-checks.md) | трафик уходит через нужный выход |
| [Сайты и внешний сторож](docs/ru/sites.md) | доступность сайтов, сертификаты, Healthchecks.io |
| [Проверка из РФ](docs/ru/probes.md) | доступность хостов с сервера в России |
| [Проверка адресов по спискам](docs/ru/address-lists.md) | есть ли IP и домены в публичных списках |
| [Если не работает](docs/ru/troubleshooting.md) | частые ошибки и что с ними делать |
| [Обновление и команды](docs/ru/update.md) | обновление, команды, место на диске |
| [Для разработчиков](docs/ru/development.md) | тесты, сборка, релизы |

Что нового: [CHANGELOG.md](CHANGELOG.md). Лицензия: [MIT](LICENSE).
