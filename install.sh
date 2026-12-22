#!/usr/bin/env bash
# Установка мониторинга Remnawave.
#   curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash
# или из скачанной папки:
#   sudo ./install.sh               установить; если уже стоит — обновить
#   sudo ./install.sh --configure   заново ответить на вопросы (прежние настройки сохранятся рядом)
#   sudo ./install.sh --add-panel   добавить ещё одну панель
#   sudo ./install.sh --version X.Y.Z   вернуться на указанную версию (потом ./install.sh — снова на последнюю)
#   с --build образы собираются на этом сервере, а не скачиваются
# Папка установки: /opt/remnawave-monitoring, другая — RWMON_DIR=/путь
set -euo pipefail

REPO="https://github.com/3APA3A-3AHO3A/remnawave-monitoring.git"
DIR="${RWMON_DIR:-/opt/remnawave-monitoring}"
BUILD=""   # --build для apply.sh

say()  { printf '%s\n' "$*"; }
step() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die()  { printf '\n\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

confirm() {   # вопрос из терминала: сам скрипт может идти через curl | bash
  local a
  printf '%s (Д/н): ' "$1" > /dev/tty
  IFS= read -r a < /dev/tty || return 1
  case "$a" in ''|д|Д|y|Y|l|L|да|Да|yes) return 0 ;; *) return 1 ;; esac
}

prepare_system() {
  [ "$(uname -s)" = Linux ] || die "Нужен сервер с Linux (проверено на Ubuntu и Debian)."
  [ "$(id -u)" = 0 ] || die "Запустите от root: sudo ./install.sh"
  if ! command -v git >/dev/null; then
    command -v apt-get >/dev/null || die "Установите git и запустите снова."
    say "Ставлю git…"
    apt-get update -qq && apt-get install -y -qq git >/dev/null
  fi
  if ! command -v docker >/dev/null; then
    confirm "Docker не найден. Установить официальным скриптом get.docker.com?" \
      || die "Без Docker мониторинг не работает. Установите его и запустите снова."
    local script
    script="$(mktemp)"
    curl -fsSL https://get.docker.com -o "$script" && sh "$script"
    rm -f "$script"
  fi
  docker info >/dev/null 2>&1 || die "Docker установлен, но не отвечает. Проверьте: systemctl status docker"
  docker compose version >/dev/null 2>&1 \
    || die "Нет плагина docker compose. Установите: apt install docker-compose-plugin"
}

get_code() {
  local here running
  # мониторинг уже работает на этом сервере — его папка, а не вторая установка рядом
  running="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' \
    rwmon-reporter 2>/dev/null || true)"
  if [ -n "$running" ] && [ -f "$running/docker-compose.yml" ]; then
    DIR="$running"; cd "$DIR"; return 0
  fi
  # запущены из скачанной папки — работаем в ней
  here="$(cd "$(dirname "${BASH_SOURCE[0]:-/nonexistent}")" 2>/dev/null && pwd || true)"
  if [ -n "$here" ] && [ -f "$here/reporter/rwmon/setup.py" ] && [ -z "${RWMON_DIR:-}" ]; then
    DIR="$here"
  elif [ ! -e "$DIR" ]; then
    step "Скачиваю в $DIR"
    git clone -q "$REPO" "$DIR"
  elif [ ! -f "$DIR/docker-compose.yml" ]; then
    die "Папка $DIR занята чем-то другим. Укажите свою: RWMON_DIR=/путь"
  fi
  cd "$DIR"
}

# git от имени владельца папки: иначе git откажется работать, а файлы станут чужими
as_owner() {
  local owner
  owner="$(stat -c %U .)"
  if [ "$owner" = root ] || [ "$owner" = UNKNOWN ]; then "$@"; else sudo -u "$owner" "$@"; fi
}

git_here() { as_owner git "$@"; }

use_version() {
  [ -d .git ] || die "Папка $DIR скачана без git, выбрать версию нельзя."
  local tag="v${1#v}"
  step "Перехожу на версию ${tag#v}"
  git_here fetch -q --tags origin || say "Нет связи с GitHub, ищу версию среди скачанных."
  git_here rev-parse -q --verify "refs/tags/$tag" >/dev/null || die "Версии ${tag#v} нет. Список: git tag"
  git_here checkout -q "$tag" || die "Не удалось сменить версию: в папке есть свои изменения."
}

# имя и версия образа — из docker-compose.yml
image() { sed -n 's|^ *image:.* \([^ ]*/rwmon-reporter:[^ ]*\)$|\1|p' docker-compose.yml | head -1; }

update_code() {
  [ -d .git ] || { say "Папка $DIR скачана без git: новую версию не скачиваю, только применяю настройки."; return 0; }
  step "Обновляю до последней версии"
  # после --version папка стоит на теге, а не на ветке
  git_here symbolic-ref -q HEAD >/dev/null || git_here checkout -q main || die "Не удалось вернуться на ветку main: в папке есть свои изменения."
  git_here pull --ff-only -q || die "Не удалось обновить: в папке есть свои изменения или нет связи с GitHub."
}

wizard() {
  [ -r /dev/tty ] || die "Мастеру нужен терминал. Запустите ./install.sh в обычной SSH-сессии."
  step "Готовлю мастер настройки"
  [ -n "$(image)" ] || update_code   # папка старой версии, ещё без готовых образов
  ./apply.sh --images $BUILD
  docker run --rm -it --network host -v "$DIR:/setup" "$(image)" setup "$@" < /dev/tty
}

reserve_ports() {
  local value file=/etc/sysctl.d/90-rwmon.conf
  value="$(docker run --rm --network host -v "$DIR/config.toml:/config/config.toml:ro" \
    "$(image)" ports 2>/dev/null || true)"
  [ -n "$value" ] || return 0
  say "Закрепляю порты проверок, чтобы их не заняли другие программы ($file)"
  echo "net.ipv4.ip_local_reserved_ports = $value" > "$file"
  sysctl -q -p "$file"
}

setting() { sed -n "s/^$1=//p" .env | tail -1 | sed "s/^'\(.*\)'\$/\1/; s/^\"\(.*\)\"\$/\1/"; }

start() {
  step "Скачиваю образы и запускаю"
  ./apply.sh $BUILD
  step "Проверяю"
  local out=""
  for _ in 1 2 3 4 5 6; do
    sleep 15
    if out="$(docker compose exec -T reporter python -m rwmon check 2>&1)"; then break; fi
  done
  say "$out"
}

finish_new() {
  local port ip
  port="$(setting GRAFANA_PORT)"; port="${port:-3300}"
  ip="$(curl -4 -fsS --max-time 5 https://icanhazip.com 2>/dev/null || hostname -I | awk '{print $1}')"
  step "Готово"
  say "Первые результаты появятся через 5–10 минут. Сводка приходит раз в сутки в 15:00 UTC."
  say ""
  say "Графики (Grafana). На своём компьютере выполните и не закрывайте окно:"
  say "  ssh -L $port:127.0.0.1:$port root@$ip"
  say "и откройте в браузере http://localhost:$port"
  say "  логин:  $(setting GRAFANA_ADMIN_USER)"
  say "  пароль: $(setting GRAFANA_ADMIN_PASSWORD)"
  if grep -q '^\[node_exporter\]' config.toml; then
    say ""
    say "Серверы нод. На каждой ноде выполните:"
    say "  curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/node/install.sh | sudo bash -s -- --monitor-ip $ip"
  fi
  say ""
  say "Папка: $DIR"
  say "Настройки: config.toml, после правки ./apply.sh"
  say "Обновить: sudo ./install.sh"
}

main() {
  local mode="" version=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --configure|--add-panel) mode="$1" ;;
      --version) mode="$1"; version="${2:-}"; shift
        [[ "$version" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Укажите версию, например: --version 3.13.0" ;;
      --build) BUILD=--build ;;
      -h|--help) sed -n '2,11s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; exit 0 ;;
      *) die "Не знаю параметр $1. Есть --configure, --add-panel, --version и --build." ;;
    esac
    shift
  done
  prepare_system
  get_code
  if [ "$mode" = --version ]; then
    [ -f config.toml ] || die "Мониторинг ещё не настроен. Запустите ./install.sh без параметров."
    use_version "$version"
    start
    step "Готово, версия ${version#v}"
    if grep -q '^use_version()' install.sh 2>/dev/null; then
      say "Вернуться на последнюю: sudo ./install.sh"
    else   # скрипт той версии ещё не умеет возвращаться с тега
      say "Вернуться на последнюю:"
      say "  curl -fsSL https://raw.githubusercontent.com/3APA3A-3AHO3A/remnawave-monitoring/main/install.sh | sudo bash"
    fi
  elif [ "$mode" = --add-panel ]; then
    [ -f config.toml ] || die "Мониторинг ещё не настроен. Запустите ./install.sh без параметров."
    wizard --add-panel
    reserve_ports
    start
  elif [ -f config.toml ] && [ -z "$mode" ]; then
    update_code
    say "Настройки не меняю: config.toml и .env остаются как есть."
    start
    step "Обновлено"
  else
    wizard
    reserve_ports
    start
    finish_new
  fi
}

# вся работа — в функции: при curl | bash скрипт сначала скачивается целиком, а exit в той же
# строке не даёт bash читать дальше файл, который обновление только что заменило
main "$@"; exit
