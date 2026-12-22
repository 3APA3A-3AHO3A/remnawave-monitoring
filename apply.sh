#!/bin/sh
# Применить изменения config.toml или обновление из git:
# скачать образы нужной версии, пересобрать конфиги и перезапустить все контейнеры.
# Данные Prometheus и Grafana при этом сохраняются.
#   ./apply.sh            образы скачиваются; не вышло — собираются здесь из папок reporter/ и checker/
#   ./apply.sh --build    собрать образы здесь, ничего не скачивая
#   ./apply.sh --images   только подготовить образы, контейнеры не трогать
set -e
cd "$(dirname "$0")"

BUILD="" ONLY_IMAGES=""
for arg in "$@"; do
  case "$arg" in
    --build) BUILD=1 ;;
    --images) ONLY_IMAGES=1 ;;
    -h|--help) sed -n '2,7s/^# \{0,1\}//p' "$0"; exit 0 ;;
    *) echo "Не знаю параметр $arg. Есть --build и --images."; exit 1 ;;
  esac
done
[ -n "$ONLY_IMAGES" ] || [ -f config.toml ] || { echo "Нет config.toml. Запустите ./install.sh"; exit 1; }

# имя и версия образа — только в docker-compose.yml
image() { sed -n "s|^ *image:.* \([^ ]*/$1:[^ ]*\)\$|\1|p" docker-compose.yml | head -1; }

build() {   # образ, папка
  mem="$(awk '/^(MemAvailable|SwapFree):/ {s += $2} END {print int(s / 1024)}' /proc/meminfo)"
  [ "$mem" -ge 1500 ] || echo "Для сборки мало памяти: свободно ${mem} МБ вместе со swap, нужно около 1500."
  docker build -q -t "$1" "$2" >/dev/null
}

# скачать; сразу после выхода версии образы ещё публикуются — тогда подождать до 10 минут
fetch() {
  tries=0
  while ! err="$(docker pull -q "$1" 2>&1 >/dev/null)"; do
    case "$err" in *"not found"*|*"manifest unknown"*) ;; *) return 1 ;; esac
    ! docker image inspect "$1" >/dev/null 2>&1 || return 1
    [ "$tries" -lt 20 ] || return 1
    [ "$tries" -gt 0 ] || echo "Образ ${1##*/} ещё публикуется, жду до 10 минут (Ctrl+C и ./apply.sh --build — собрать здесь)"
    tries=$((tries + 1))
    sleep 30
  done
}

prepare() {   # имя образа, папка с исходниками
  img="$(image "$1")"
  if [ -n "$BUILD" ]; then
    echo "Собираю $1"
    build "$img" "$2"
  elif [ -n "$(git -c safe.directory="$PWD" status --porcelain -- "$2" 2>/dev/null)" ]; then
    echo "В папке $2 есть свои изменения, поэтому собираю $1 из неё"
    build "$img" "$2"
  elif fetch "$img"; then
    echo "Скачан ${img##*/}"
  elif docker image inspect "$img" >/dev/null 2>&1; then
    echo "Не удалось проверить ${img##*/}, использую уже скачанный"
  else
    echo "Не удалось скачать ${img##*/}, собираю на этом сервере (3–10 минут)"
    build "$img" "$2"
  fi
}

prepare rwmon-reporter reporter
prepare rwmon-xray-checker checker
[ -z "$ONLY_IMAGES" ] || exit 0

running() { docker inspect -f '{{.Config.Image}}' "$1" 2>/dev/null || true; }
OLD_REPORTER="$(running rwmon-reporter)"
OLD_CHECKER="$(running rwmon-checker)"

if ! docker compose up -d --no-build --force-recreate --remove-orphans; then
  echo
  echo "Не запустилось. Сообщение контейнера config (обычно — ошибка в config.toml):"
  docker compose logs --no-log-prefix --tail 20 config
  exit 1
fi

# прошлая версия образа остаётся для отката, более старые — убираем
clean() {   # имя образа, прошлый образ
  now="$(image "$1")"
  [ -n "$2" ] && [ "$2" != "$now" ] || return 0
  docker image ls --filter label=rwmon --format '{{.Repository}}:{{.Tag}}' | grep -E "(^|/)$1:" \
    | grep -vxF -e "$now" -e "$2" | grep -v -e ':latest$' -e ':<none>$' \
    | while read -r old; do docker rmi "$old" >/dev/null 2>&1 || true; done
}
clean rwmon-reporter "$OLD_REPORTER"
clean rwmon-xray-checker "$OLD_CHECKER"
# после сборки на месте старые образы остаются без имени — убираем только свои
docker image prune -f --filter label=rwmon >/dev/null || true

sleep 5
docker compose ps -a
echo
echo "Проверка (через минуту): docker compose exec reporter python -m rwmon check"
