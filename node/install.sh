#!/usr/bin/env bash
# Метрики сервера ноды для remnawave-monitoring. Запускается на каждой ноде один раз:
#   sudo ./install.sh --monitor-ip <IP сервера мониторинга>
#
# Что ставит:
#   - prometheus-node-exporter (пакет Ubuntu/Debian): диск, память, процессор, соединения;
#   - /usr/local/sbin/rwmon-egress и cron раз в минуту: работают ли выходы ноды (WARP, Psiphon,
#     если они есть) и сколько памяти занимает Xray;
#   - cron раз в 15 минут: возраст geoip.dat и geosite.dat, если задана или найдена их папка;
#   - правило ufw: порт 9100 открыт только для сервера мониторинга.
# Панель, Xray и его настройки не трогает. Повторный запуск обновляет скрипты.
#
# Параметры:
#   --monitor-ip IP      кому открыть порт 9100
#   --warp-port N        SOCKS-порт warp-cli на ноде (6000)
#   --psiphon-port N     SOCKS-порт Psiphon на ноде (1080)
#   --geo-dir /путь      папка с geoip.dat и geosite.dat (/opt/remnanode/geodata)
#   --no-firewall        не трогать ufw
#   --uninstall          убрать скрипты и cron; node_exporter и правило ufw остаются
set -euo pipefail

PROM_DIR=/var/lib/prometheus/node-exporter
BIN=/usr/local/sbin/rwmon-egress
CRON=/etc/cron.d/rwmon-egress
GEO_CRON=/etc/cron.d/rwmon-geodata
CONF=/etc/default/rwmon-node
PORT=9100

MONITOR_IP=""; FIREWALL=1; UNINSTALL=0
WARP_PORT=""; PSIPHON_PORT=""; GEO_DIR=""

die() { echo "Ошибка: $*" >&2; exit 1; }
need() { [ $# -ge 2 ] && [ -n "$2" ] || die "у параметра $1 нет значения"; }
is_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }

usage() { cat <<'TXT'
sudo ./install.sh --monitor-ip <IP сервера мониторинга>
  --warp-port N      SOCKS-порт warp-cli на ноде (6000)
  --psiphon-port N   SOCKS-порт Psiphon на ноде (1080)
  --geo-dir /путь    папка с geoip.dat и geosite.dat (/opt/remnanode/geodata)
  --no-firewall      не трогать ufw
  --uninstall        убрать скрипты и cron
TXT
}

# Прежние значения: из файла настроек или из скрипта, который стоял раньше
saved() {
  local v=""
  [ ! -f "$CONF" ] || v="$(sed -n "s/^$1=\"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p" "$CONF" | tail -1)"
  if [ -z "$v" ] && [ -f "$BIN" ]; then v="$(sed -n "s/^$1=\"\([0-9]*\)\"\$/\1/p" "$BIN" | head -1)"; fi
  echo "$v"
}

egress_script() { cat <<'EOF'
#!/bin/bash
# remnawave-monitoring, node/install.sh: проверка выходов ноды (cron /etc/cron.d/rwmon-egress).
# Метрики — в /var/lib/prometheus/node-exporter/rwmon-egress.prom (текстовый сборщик node_exporter).
# Порты — в /etc/default/rwmon-node. Запуск руками ничего на ноде не меняет.
set -u
WARP_PORT=6000
PSIPHON_PORT=1080
DIR="${RWMON_PROM_DIR:-/var/lib/prometheus/node-exporter}"
CONF="${RWMON_CONF:-/etc/default/rwmon-node}"
# shellcheck disable=SC1090
[ -r "$CONF" ] && . "$CONF"
URL="https://www.cloudflare.com/cdn-cgi/trace"
TRIES=2                     # одна случайная неудача — ещё не сбой
TIMEOUT=10
[ -d "$DIR" ] || exit 0
TMP=$(mktemp -d) || exit 0
trap 'rm -rf "$TMP"' EXIT

# Адрес, на котором слушает порт: 127.0.0.1, шлюз docker0 и т.п.; пусто — не слушает
listen_addr() {
    local a
    a=$(ss -H -ltn 2>/dev/null | awk '{print $4}' | grep -E ":$1\$" | head -1)
    [ -n "$a" ] || return 1
    a="${a%:*}"; a="${a#[}"; a="${a%]}"
    case "$a" in ''|'*'|0.0.0.0|::) a=127.0.0.1 ;; esac
    echo "$a"
}

# probe <имя> <аргументы curl>: пишет метрики в $TMP/<имя>
probe() {
    local name=$1 i t0 t1 body ip loc warp up=0 lat=0
    shift
    for i in $(seq 1 $TRIES); do
        t0=$(date +%s%N)
        body=$(curl -fsS --max-time $TIMEOUT "$@" "$URL" 2>/dev/null)
        t1=$(date +%s%N)
        ip=$(printf '%s\n' "$body" | sed -n 's/^ip=//p' | head -1)
        if [ -n "$ip" ]; then up=1; break; fi
        [ "$i" -lt $TRIES ] && sleep 3
    done
    {
        echo "rwmon_egress_up{egress=\"$name\"} $up"
        if [ "$up" = 1 ]; then
            loc=$(printf '%s\n' "$body" | sed -n 's/^loc=//p' | head -1 | tr -cd 'A-Za-z')
            warp=$(printf '%s\n' "$body" | sed -n 's/^warp=//p' | head -1)
            lat=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.3f", (b - a) / 1e9 }')
            ip=$(printf '%s' "$ip" | tr -cd '0-9a-fA-F.:')
            echo "rwmon_egress_latency_seconds{egress=\"$name\"} $lat"
            echo "rwmon_egress_cloudflare_warp{egress=\"$name\"} $([ "$warp" = on ] || [ "$warp" = plus ] && echo 1 || echo 0)"
            echo "rwmon_egress_exit_info{egress=\"$name\",ip=\"$ip\",country=\"$loc\"} 1"
        fi
    } > "$TMP/$name"
}

# Без выхода — напрямую: чтобы отличать «выход сломан» от «у ноды нет интернета»
probe direct &
if ip link show warp >/dev/null 2>&1; then probe warp --interface warp & fi
if a=$(listen_addr "$WARP_PORT"); then probe warpcli --socks5-hostname "$a:$WARP_PORT" & fi
if a=$(listen_addr "$PSIPHON_PORT"); then probe psiphon --socks5-hostname "$a:$PSIPHON_PORT" & fi
wait

# Xray ноды (в контейнере remnanode): самый большой по памяти процесс xray/rw-core в docker.
# Клиентский xray на самом сервере (служба systemd, не docker) не в счёт.
xray_metrics() {
    local d comm rss best=0 pid="" age
    for d in /proc/[0-9]*; do
        read -r comm < "$d/comm" 2>/dev/null || continue
        case "$comm" in xray|rw-core) ;; *) continue ;; esac
        grep -qE 'docker|containerd' "$d/cgroup" 2>/dev/null || continue
        rss=$(awk '/^VmRSS:/ { printf "%d", $2 * 1024 }' "$d/status" 2>/dev/null)
        if [ -n "$rss" ] && [ "$rss" -gt "$best" ]; then best=$rss; pid=${d#/proc/}; fi
    done
    [ -n "$pid" ] || return 0
    age=$(ps -o etimes= -p "$pid" 2>/dev/null | tr -d ' ')
    echo "rwmon_xray_rss_bytes $best"
    [ -n "$age" ] && echo "rwmon_xray_start_time_seconds $(( $(date +%s) - age ))"
    return 0
}

{
    echo "# HELP rwmon_egress_up Выход ноды работает (1) или нет (0) — cron rwmon-egress"
    echo "# TYPE rwmon_egress_up gauge"
    cat "$TMP"/* 2>/dev/null
    echo "rwmon_egress_timestamp_seconds $(date +%s)"
    xray_metrics
} > "$DIR/.rwmon-egress.prom.tmp" && mv "$DIR/.rwmon-egress.prom.tmp" "$DIR/rwmon-egress.prom"
EOF
}

geo_cron() { cat <<EOF
# remnawave-monitoring: возраст geo-баз для node_exporter (алерт «Geo-базы не обновляются»)
*/15 * * * * root d=$PROM_DIR; [ -d \$d ] && { for f in geoip geosite; do echo "rwmon_geodata_mtime_seconds{file=\"\$f.dat\"} \$(stat -c \%Y $GEO_DIR/\$f.dat 2>/dev/null || echo 0)"; done > \$d/rwmon-geodata.prom.tmp && mv \$d/rwmon-geodata.prom.tmp \$d/rwmon-geodata.prom; }
EOF
}

put() {   # put <файл> <права>: содержимое со стандартного ввода, файл заменяется целиком
  local tmp
  tmp="$(mktemp "$(dirname "$1")/.rwmon.XXXXXX")"
  cat > "$tmp" && chmod "$2" "$tmp" && mv -f "$tmp" "$1"
}

uninstall() {
  rm -f "$CRON" "$GEO_CRON" "$BIN" "$CONF" "$PROM_DIR/rwmon-egress.prom" "$PROM_DIR/rwmon-geodata.prom"
  echo "Скрипты и cron убраны. node_exporter остался, удалить его: sudo apt remove prometheus-node-exporter"
}

install_exporter() {
  if [ "$(dpkg-query -W -f '${Status}' prometheus-node-exporter 2>/dev/null)" != 'install ok installed' ]; then
    if [ -n "$(ss -H -ltn "sport = :$PORT" 2>/dev/null)" ]; then
      die "порт $PORT уже занят другой программой. Если это свой node_exporter, замените его пакетом prometheus-node-exporter"
    fi
    echo "Ставлю node_exporter…"
    # NEEDRESTART_SUSPEND: установка пакета не должна перезапускать другие службы ноды
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    apt-get update -qq || true
    # без рекомендаций: пакет тянет сборщики smartmontools и ipmitool, они не нужны
    apt-get install -y -qq --no-install-recommends prometheus-node-exporter cron curl iproute2 procps >/dev/null \
      || die "не удалось установить prometheus-node-exporter"
  fi
  systemctl enable --now prometheus-node-exporter >/dev/null 2>&1 || true
  mkdir -p "$PROM_DIR"
}

firewall() {
  if [ "$FIREWALL" = 0 ]; then return 0; fi
  if command -v ufw >/dev/null && [[ "$(ufw status 2>/dev/null)" == *'Status: active'* ]]; then
    ufw allow from "$MONITOR_IP" to any port "$PORT" proto tcp comment 'node_exporter' >/dev/null
    echo "✓ порт $PORT открыт только для $MONITOR_IP"
  else
    echo "! ufw не включён: закройте порт $PORT в своём файрволе для всех, кроме $MONITOR_IP"
  fi
}

main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --monitor-ip)   need "$@"; MONITOR_IP=$2; shift 2 ;;
      --warp-port)    need "$@"; WARP_PORT=$2; shift 2 ;;
      --psiphon-port) need "$@"; PSIPHON_PORT=$2; shift 2 ;;
      --geo-dir)      need "$@"; GEO_DIR=${2%/}; shift 2 ;;
      --no-firewall)  FIREWALL=0; shift ;;
      --uninstall)    UNINSTALL=1; shift ;;
      -h|--help)      usage; exit 0 ;;
      *) usage >&2; die "неизвестный параметр $1" ;;
    esac
  done
  [ "$(id -u)" = 0 ] || die "запустите от root: sudo ./install.sh …"
  if [ "$UNINSTALL" = 1 ]; then uninstall; return 0; fi

  WARP_PORT="${WARP_PORT:-$(saved WARP_PORT)}";          WARP_PORT="${WARP_PORT:-6000}"
  PSIPHON_PORT="${PSIPHON_PORT:-$(saved PSIPHON_PORT)}"; PSIPHON_PORT="${PSIPHON_PORT:-1080}"
  GEO_DIR="${GEO_DIR:-$(saved GEO_DIR)}";                GEO_DIR="${GEO_DIR:-/opt/remnanode/geodata}"
  is_port "$WARP_PORT" || die "--warp-port: нужен номер порта"
  is_port "$PSIPHON_PORT" || die "--psiphon-port: нужен номер порта"
  [[ "$GEO_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "--geo-dir: нужен полный путь без пробелов"
  if [ "$FIREWALL" = 1 ] && ! [[ "$MONITOR_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$|^[0-9A-Fa-f:]*:[0-9A-Fa-f:]+$ ]]; then
    die "укажите IP сервера мониторинга: --monitor-ip 203.0.113.10 (или --no-firewall)"
  fi
  command -v apt-get >/dev/null || die "нужен сервер с Ubuntu или Debian"

  install_exporter
  put "$CONF" 644 <<EOF
# Настройки rwmon-egress (remnawave-monitoring, node/install.sh)
WARP_PORT="$WARP_PORT"
PSIPHON_PORT="$PSIPHON_PORT"
GEO_DIR="$GEO_DIR"
EOF
  egress_script | put "$BIN" 755
  put "$CRON" 644 <<EOF
# remnawave-monitoring: выходы ноды для мониторинга (алерт «Выход не работает на ноде»)
* * * * * root $BIN >/dev/null 2>&1
EOF
  if [ -f "$GEO_DIR/geoip.dat" ] || [ -f "$GEO_DIR/geosite.dat" ]; then
    geo_cron | put "$GEO_CRON" 644
    echo "✓ возраст geo-баз: $GEO_DIR"
  elif [ -f "$GEO_CRON" ]; then
    echo "! в $GEO_DIR нет geo-баз, прежний $GEO_CRON оставлен как есть"
  fi
  firewall

  "$BIN"
  [ -s "$PROM_DIR/rwmon-egress.prom" ] || die "проверка выходов не записала результат в $PROM_DIR"
  echo "✓ выходы ноды:"
  sed -n 's/^rwmon_egress_up{egress="\(.*\)"} 1$/    \1 работает/p; s/^rwmon_egress_up{egress="\(.*\)"} 0$/    \1 НЕ работает/p' \
    "$PROM_DIR/rwmon-egress.prom"
  local up=0 i
  for i in 1 2 3 4 5; do
    if curl -fsS --max-time 5 "http://127.0.0.1:$PORT/metrics" 2>/dev/null | grep -c '^rwmon_egress_up' >/dev/null; then
      up=1; break
    fi
    sleep "$i"
  done
  [ "$up" = 1 ] || die "node_exporter не отдаёт метрики на порту $PORT: systemctl status prometheus-node-exporter"
  echo "Готово. Мониторинг увидит этот сервер в течение 10 минут, если в config.toml включён [node_exporter]."
}

main "$@"
