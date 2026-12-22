# xray-checker v1.3.1 с шестью патчами: Hysteria2 + Salamander packetSize, keepAlivePeriod, повторные попытки,
# изменения хостов без перезапуска, IP выхода и причина сбоя в метриках, новое API libxray.
#
# Официальный xray-checker теряет параметр packetSize у обфускации Salamander.
# С packetSize ядро Xray работает в режиме Gecko, который несовместим с обычным
# Salamander, и сервер молча отбрасывает пакеты проверки (ошибка EOF).
# Патч маленький: packetSize берётся из параметра fm ссылки и передаётся в Xray.
#
# check-retries.patch: одна неудачная попытка (например, EOF от WARP после простоя)
# больше не считается сбоем — проверка повторяется PROXY_CHECK_ATTEMPTS раз
# с паузой PROXY_CHECK_RETRY_DELAY секунд.
#
# xray-hysteria-keepalive.patch: keepAlivePeriod из подписки (параметр fm ссылки или finalmask
#   в Xray JSON) попадает в конфиг Xray. Без него сервер закрывает соединение Hysteria после
#   нескольких секунд тишины (его maxIdleTimeout), хотя клиенты остаются на связи.
#
# name-refresh.patch: любое изменение хоста в панели подхватывается само, без перезапуска.
#   xray-checker сравнивал новую подписку со старой только по подключению (адрес, порт,
#   UUID) и меткам. Всё остальное — переименование, finalmask (salamander packetSize, port
#   hopping), sni, path, xhttp extra — считалось «без изменений»: в метриках оставалось
#   старое имя («Хосты не проверяются»), а проверка шла со старым конфигом Xray (ложные EOF
#   по всем Hysteria после удаления packetSize). Теперь сравнивается хеш всего разобранного
#   конфига хоста — из него и собирается outbound Xray. Одинаково для ссылок и Xray JSON
#   (пробы из РФ). Index и StableID выставляет сам checker — в хеш не входят.
#   При переименовании прошлый результат переходит на новое имя, а не пропадает до следующей проверки.
#
# rwmon-metrics.patch: две метрики для алертов.
#   xray_proxy_exit_ip{..., ip="…"} — с какого IP проверка вышла в интернет. Если это
#   IP одной из наших нод, запрос ушёл напрямую, мимо WARP или Psiphon: по одному
#   «IP отличается от IP сервера проверки» этого не видно.
#   xray_proxy_error_code — причина сбоя числом (таймаут, обрыв, отказ, TLS, DNS…),
#   её алерт пишет в сообщении. Числа — в checker/errcode.go патча и в render.py.
#
# xray-libxray-api.patch: libxray под xray-core v26.11 убрал старую функцию разбора ссылок
#   (base64 на входе и выходе) — переходник на новую share.ConvertShareLinksToXrayJson.
#
# Когда исправления появятся в самом xray-checker, этот файл можно удалить
# и взять в docker-compose.yml образ kutovoys/xray-checker.

FROM golang:1.27-alpine AS builder
ARG XC_VERSION=v1.3.1
ENV CGO_ENABLED=0 GO111MODULE=on
RUN apk add --no-cache git patch
RUN git clone --depth 1 --branch ${XC_VERSION} https://github.com/kutovoys/xray-checker /src
WORKDIR /src
COPY *.patch /tmp/patches/
RUN for p in /tmp/patches/*.patch; do patch -p1 < "$p" || exit 1; done
# Свежие версии библиотек с исправлениями уязвимостей: xray-checker v1.3.1 тянет их старыми
# (их находит сканер образов). xray-core — по коммиту релиза v26.11.9: схема версий xray-core
# (v26.x) не совпадает с модулями Go. Сломается сборка или тесты — откатить XRAY_CORE.
# libxray (разбор ссылок в xray-checker) — коммит, собранный с этим же xray-core.
ARG XRAY_CORE=676eaf66f8f05d4d558ee7a74b4736623d3feeb9
ARG LIBXRAY=6e33510350d18a9b906495ff81ae9eb572144ddd
# Модули качаются с proxy.golang.org и sum.golang.org: при обрыве связи пробуем ещё раз.
RUN n=1; until go get github.com/xtls/xray-core@${XRAY_CORE} github.com/xtls/libxray@${LIBXRAY} \
        golang.org/x/net@latest golang.org/x/crypto@latest golang.org/x/text@latest \
        google.golang.org/grpc@latest github.com/klauspost/compress@latest && \
    go mod tidy && go mod download; do \
        [ "$n" -lt 3 ] || exit 1; n=$((n + 1)); echo "Не скачалось, попытка $n"; sleep 15; \
    done
RUN go build -ldflags="-s -w -X main.version=${XC_VERSION}-rwmon" -o /usr/bin/xray-checker .

FROM alpine:3.25
# по этой метке apply.sh находит старые версии образа
LABEL rwmon="1"
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 appuser && \
    mkdir -p /app/geo && chown -R appuser:appuser /app
WORKDIR /app
COPY --from=builder /usr/bin/xray-checker /usr/bin/xray-checker
# все проверки из config.toml — процессами в одном контейнере (см. run-all.sh)
COPY run-all.sh /usr/bin/rwmon-checkers
USER appuser
ENTRYPOINT ["/usr/bin/rwmon-checkers"]
