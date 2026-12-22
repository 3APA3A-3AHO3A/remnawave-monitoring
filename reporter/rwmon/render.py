"""Генерация конфигов Prometheus и Grafana из config.toml.

Запускается отдельным контейнером `config` перед Prometheus и Grafana
(см. docker-compose.yml). Руками эти файлы не правятся: поменяли
config.toml → перезапустили (`./apply.sh`).

Файлы пишутся в JSON — это тоже корректный YAML, лишние библиотеки не нужны.
"""
import json
import math
import os
import shutil

from .util import promql_regex

OUT = os.environ.get('RWMON_GENERATED', '/generated')
SRC = os.environ.get('RWMON_SRC', '/src')
DS = 'rwmon-prometheus'


def checkers(cfg):
    """Процессы xray-checker на сервере мониторинга: [(id, подпись, порт метрик, первый порт Xray)].
    «На ноду» (xray) и «через вход» (entry) встроены, остальные — проверки маршрутов из [[check]].
    Проверка из РФ работает на пробах (probe/), здесь её нет."""
    out = [('xray', 'На ноду', 2112, 21000), ('entry', 'Через вход', 2121, 30000)]
    for i, c in enumerate(cfg.route_checks):
        out.append((c.id, c.title, 2113 + i, 22000 + 1000 * i))
    return out


def _write(path, data, mode=0o644, owner=None):
    path = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        if isinstance(data, str):
            f.write(data)
        else:
            json.dump(data, f, ensure_ascii=False, indent=2)
    os.chmod(path, mode)
    if owner is not None:
        try:
            os.chown(path, owner, owner)
        except PermissionError:          # не root (тесты) — оставляем как есть
            pass


# ── Prometheus ───────────────────────────────────────────────

# имя в сертификате пробы (subjectAltName, см. probe/install.sh)
PROBE_TLS_NAME = 'rwmon-probe'


def probe_jobs(cfg):
    """Сайты из РФ (blackbox exporter на пробах): Prometheus просит пробу открыть каждый сайт
    из списка, который пишет reporter (/links/probe-http.json). Хосты проба проверяет сама
    (xray-checker) и присылает результаты в reporter — см. feed.py."""
    jobs = []
    for p in cfg.probes:
        scheme, _, hostport = p.url.partition('://')
        for kind, module, file in (('http', 'http_2xx', 'probe-http.json'),):
            job = {
                'job_name': f'probe-{p.name}-{kind}', 'metrics_path': '/probe', 'params': {'module': [module]},
                'scheme': scheme, 'scrape_interval': '60s', 'scrape_timeout': '20s',
                # у пробы самоподписанный сертификат: с ca из install.sh Prometheus сверяет его
                # и пароль пробы не уйдёт подставному серверу; без ca — по-старому, без проверки
                'tls_config': ({'ca_file': f'/etc/rwmon/prometheus/probe-{p.name}.crt',
                                'server_name': PROBE_TLS_NAME} if p.ca
                               else {'insecure_skip_verify': True}),
                'file_sd_configs': [{'files': [f'/links/{file}'], 'refresh_interval': '1m'}],
                'relabel_configs': [
                    {'source_labels': ['__address__'], 'target_label': '__param_target'},
                    # у сайтов с any_status свой модуль пробы (любой HTTP-ответ = сайт жив)
                    {'source_labels': ['module'], 'regex': '(.+)', 'target_label': '__param_module'},
                    {'action': 'labeldrop', 'regex': 'module'},
                    {'source_labels': ['__param_target'], 'target_label': 'address'},
                    {'target_label': 'instance', 'replacement': p.name},
                    {'target_label': 'probe', 'replacement': p.name},
                    {'target_label': 'kind', 'replacement': kind},
                    {'target_label': '__address__', 'replacement': hostport},
                ],
            }
            if p.user:
                job['basic_auth'] = {'username': p.user, 'password': p.password}
            jobs.append(job)
    return jobs


# Метрики node_exporter, которые нужны графикам «Серверы нод»; остальное не храним
NODE_METRICS = ('node_cpu_seconds_total|node_memory_(MemTotal|MemAvailable|SwapTotal|SwapFree)_bytes|'
                'node_filesystem_(size|avail)_bytes|node_nf_conntrack_entries(_limit)?|node_boot_time_seconds|'
                'node_network_(receive|transmit)_bytes_total|node_disk_(read|written)_bytes_total|'
                # «нужна перезагрузка» (сборщик apt пакета) и возраст geo-баз (cron rwmon-geodata на ноде)
                'node_reboot_required|rwmon_geodata_mtime_seconds|'
                # TCP-сокеты ядра и OOM killer: ранние алерты о всплеске соединений и нехватке памяти
                'node_sockstat_TCP_(inuse|tw|alloc)|node_netstat_Tcp_CurrEstab|node_vmstat_oom_kill|'
                # память и запуск процесса Xray (тот же cron rwmon-egress из node/install.sh)
                'rwmon_xray_.*|'
                # выходы ноды: WARP, warp-cli, Psiphon (cron rwmon-egress из node/install.sh)
                'rwmon_egress_.*')
# Выход ноды «не работает», если cron rwmon-egress не писал результат дольше этого
EGRESS_STALE_SECONDS = 300
PROXY_REASONS = {
    1: 'таймаут',
    2: 'соединение отклонено',
    3: 'неверный логин или пароль (или IP мониторинга не пускают)',
    4: 'отвечает не как прокси',
    5: 'адрес прокси не найден в DNS',
    9: 'обрыв соединения',
}
GEODATA_STALE_DAYS = 2
# Числа совпадают с константами в gemini.py
GEMINI_REASONS = {
    1: 'Google отказывает IP, с которого выходит хост (ошибка 1060)',
    2: 'Google показывает капчу вместо Gemini',
    3: 'Gemini не отвечает: таймаут, обрыв или ошибка HTTP',
}


def node_job(cfg):
    """node_exporter на нодах: список адресов пишет reporter (/links/nodes.json) по нодам панелей."""
    if not cfg.node_exporter_port:
        return []
    return [{
        'job_name': 'node', 'scrape_interval': '60s', 'scrape_timeout': '15s',
        'file_sd_configs': [{'files': ['/links/nodes.json'], 'refresh_interval': '1m'}],
        'metric_relabel_configs': [
            {'source_labels': ['__name__'], 'regex': NODE_METRICS, 'action': 'keep'},
            # диски и сети контейнеров, туннелей и виртуальных устройств графикам не нужны
            {'source_labels': ['device'], 'regex': '(lo|docker.*|veth.*|br-.*|warp.*|wg.*|tun.*|loop.*|ram.*|dm-.*)',
             'action': 'drop'},
            {'source_labels': ['fstype'], 'regex': '(tmpfs|overlay|squashfs|ramfs|devtmpfs|nsfs|fuse.*)',
             'action': 'drop'},
        ],
    }]


def prometheus(cfg):
    return {
        'global': {'scrape_interval': '30s', 'evaluation_interval': '30s'},
        'scrape_configs': [
            {'job_name': 'reporter', 'static_configs': [{'targets': [f'127.0.0.1:{cfg.reporter_port}']}]},
            {'job_name': 'xray-checker', 'scrape_interval': '60s',
             'static_configs': [{'targets': [f'127.0.0.1:{port}'], 'labels': {'check': check}}
                                for check, _, port, _ in checkers(cfg)],
             # к какой панели относится проверка, знает rwmon_host (см. links.py)
             'metric_relabel_configs': [{'action': 'labeldrop', 'regex': 'sub_name|group_name'}]},
        ] + probe_jobs(cfg) + node_job(cfg),
    }


# ── Grafana: алерты ──────────────────────────────────────────

NAMES = '* on (panel, node_uuid) group_left (node_name, panel_title) topk by (panel, node_uuid) (1, rwmon_node_info)'


# Причина сбоя проверки хоста: xray_proxy_error_code (патч rwmon-metrics.patch) → текст.
# Числа совпадают с константами в патче (checker/errcode.go). Проверка идёт через локальный
# Xray, поэтому отказ, сброс, DNS и TLS до самого хоста почти всегда выглядят как закрытое
# соединение (3) или таймаут (2), а 6 говорит о проверочном сайте.
ERROR_REASONS = {
    2: 'хост не ответил вовремя (таймаут)',
    3: 'соединение закрыто без ответа',
    4: 'соединение сброшено',
    5: 'в соединении отказано',
    6: 'ошибка TLS проверочного сайта',
    7: 'имя проверочного сайта не разрешилось (DNS)',
    8: 'ответ пришёл, но не тот',
    9: 'не отвечает Xray самой проверки (на сервере, с которого она идёт)',
}


def _reason_by_code(codes, value='$values.B.Value'):
    """Шаблон аннотации: число из значения правила → текст; неизвестное число — пусто."""
    out = f'{{{{ $c := printf "%.0f" {value} }}}}'
    for i, (code, text) in enumerate(codes.items()):
        out += f'{{{{ {"if" if i == 0 else "else if"} eq $c "{code}" }}}}{text}'
    return out + '{{ end }}'


HOST_REASON = _reason_by_code(ERROR_REASONS)


def _rule(uid, title, expr, for_, summary, recovered, description, scope, severity='critical', window=900,
          paused=False, labels=None, reason='', any_value=False):
    """reason — шаблон аннотации «с чем столкнулись»: строка в сообщении рядом с хостом/нодой.
    Значение правила (B) несёт подробность — код причины, число клиентов, дни; метки
    от неё не зависят, поэтому смена подробности не порождает «восстановилось/упало».
    any_value — правило срабатывает на любую строку A (значение может быть 0 и меньше)."""
    annotations = {'summary': summary, 'recovered': recovered, 'description': description}
    if reason:
        annotations['reason'] = reason
    return {
        'uid': uid, 'title': title, 'condition': 'C',
        'data': [
            {'refId': 'A', 'relativeTimeRange': {'from': window, 'to': 0}, 'datasourceUid': DS,
             'model': {'refId': 'A', 'expr': expr.strip(), 'instant': True, 'range': False,
                       'intervalMs': 1000, 'maxDataPoints': 43200}},
            {'refId': 'B', 'datasourceUid': '__expr__',
             'model': {'refId': 'B', 'type': 'reduce', 'expression': 'A', 'reducer': 'last',
                       'settings': {'mode': 'dropNN'}}},
            {'refId': 'C', 'datasourceUid': '__expr__',
             'model': {'refId': 'C', 'type': 'threshold', 'expression': 'B',
                       'conditions': [{'evaluator': {'type': 'gt', 'params': [-1e9 if any_value else 0]}}]}},
        ],
        'noDataState': 'OK', 'execErrState': 'Error', 'for': for_,
        'labels': {'severity': severity, 'scope': scope, **(labels or {})},
        'annotations': annotations,
        'isPaused': paused,
    }


def checked_hosts(check):
    """rwmon_host тех хостов, которые эта проверка должна проверять:
    «Подключение» — все, проверки маршрутов — те, кому они нужны (метка <id проверки>="1").
    Хост, общий для нескольких панелей, берётся один раз — строкой primary="1" (см. exporter)."""
    return 'rwmon_host{primary="1"}' if check == 'xray' else f'rwmon_host{{primary="1", {check}="1"}}'


def host_checks(check, cond='== 0'):
    """Результат проверки по каждому хосту каждой панели: rwmon_host × xray_proxy_status.
    Один хост, общий для двух панелей, даёт две строки — по одной на панель."""
    hosts = checked_hosts(check)
    # max by: при обновлении списка у одного имени ненадолго бывает две серии
    return f'{hosts} * on (name) group_left (check) (max by (name, check) (xray_proxy_status{{check="{check}"}}) {cond})'


def _checker(check):
    """Значение — код причины сбоя (xray_proxy_error_code), без него 1."""
    failed = host_checks(check)
    if check != 'xray':
        # если хост не отвечает целиком — об этом уже скажет проверка «Подключение»
        failed = f'({failed}) unless on (name) (xray_proxy_status{{check="xray"}} == 0)'
    code = f'max by (name) (xray_proxy_error_code{{check="{check}"}})'
    return f'(({failed}) * 0 + on (name) group_left () {code}) or (({failed}) * 0 + 1)'


# Итог по хосту (rwmon_host_state, считает reporter — exporter.host_state) → текст в алерте
HOST_STATES = {
    1: 'не открывается из РФ, а вход и нода работают — блокировка в РФ?',
    2: 'не работает вход (прокладка, CDN), нода отвечает',
    3: 'нода не отвечает',
    4: 'не открывается из РФ, нода отвечает — сломан вход или он заблокирован',
}


def host_down():
    """Хост не работает: rwmon_host_state > 0 на каждую панель хоста. Значение — код итога."""
    return 'rwmon_host{primary="1"} * on (name) group_left () (max by (name) (rwmon_host_state) > 0)'


def _bypass(check):
    """Проверка прошла, но ответ пришёл с IP одной из наших нод: запрос ушёл напрямую,
    мимо WARP/Psiphon (например, выход упал, а балансировщик переключился на direct).
    IP выхода отдаёт xray-checker (патч rwmon-metrics.patch), IP нод — reporter (rwmon_node_address).
    Метка via — нода, с чьего IP вышел запрос."""
    node_by_ip = ('max by (ip, via) (label_replace(rwmon_node_address * on (panel, node_uuid) group_left (node) '
                  'topk by (panel, node_uuid) (1, rwmon_node_info), "via", "$1", "node", "(.*)"))')
    # topk by (name): у одного имени при обновлении списка ненадолго бывает две серии
    via_node = (f'topk by (name) (1, max by (name, check, via) (xray_proxy_exit_ip{{check="{check}"}} '
                f'* on (ip) group_left (via) topk by (ip) (1, {node_by_ip})))')
    return f'({checked_hosts(check)} * on (name) group_left (check, via) {via_node}) * 0 + 1'


def unchecked(cfg):
    """Хост должен проверяться, а результата нет."""
    out = []
    for c, _, _, _ in checkers(cfg):
        hosts = 'rwmon_host{primary="1", entry="1"}' if c == 'entry' else checked_hosts(c)
        out.append(f'({hosts} unless on (name) xray_proxy_status{{check="{c}"}})')
    return ' or '.join(out)


def _exit_join(check, info_filter):
    """Хосты проверки, у которых IP выхода есть в rwmon_exit_info с отбором info_filter."""
    exit_info = (f'topk by (name) (1, max by (name, check, country, asn, as_org) (xray_proxy_exit_ip{{check="{check}"}} '
                 f'* on (ip) group_left (country, asn, as_org) ({info_filter})))')
    return f'({checked_hosts(check)} * on (name) group_left (check, country, asn, as_org) {exit_info}) * 0 + 1'


def _direct(check):
    """egress = "node": ответ пришёл не с IP ни одной из наших нод."""
    not_node = (f'topk by (name) (1, max by (name, check, ip) (xray_proxy_exit_ip{{check="{check}"}} '
                f'unless on (ip) max by (ip) (rwmon_node_address)))')
    return f'({checked_hosts(check)} * on (name) group_left (check, ip) {not_node}) * 0 + 1'


def _egress_filter(c):
    """rwmon_exit_info, где страна или сеть выхода не те, что ждёт проверка."""
    parts = []
    if c.egress_country:
        parts.append(f'rwmon_exit_info{{country!~{promql_regex(sorted(c.egress_country))}}}')
    if c.egress_asn:
        parts.append(f'rwmon_exit_info{{asn!~{promql_regex([str(a) for a in sorted(c.egress_asn)])}}}')
    return ' or '.join(parts)


def route_rules(cfg, for_check):
    """Правила проверок маршрутов: «не работает» и, если задано ожидание выхода, «вышло не туда».
    uid прежних WARP и Psiphon (rwmon-warp-down…) не меняются: история алертов сохраняется."""
    out = []
    for c in cfg.route_checks:
        t = c.title
        out.append(_rule(f'rwmon-{c.id}-down', f'{t} не работает', _checker(c.id), for_check,
                         f'{t} не работает', f'{t} снова работает',
                         (c.alert or f'Через ноду не открывается {c.url}.') + ' Две проверки подряд.', 'host',
                         reason=HOST_REASON))
        if c.egress == 'other':
            out.append(_rule(f'rwmon-{c.id}-bypass', f'Трафик идёт мимо {t}', _bypass(c.id), for_check,
                             f'Трафик идёт мимо {t}', f'Трафик снова идёт через {t}',
                             f'Адрес проверки «{t}» открылся, но с IP самой ноды: запрос ушёл напрямую. Обычно '
                             'выход упал, а балансировщик переключился на прямой, или правило маршрутизации на '
                             'ноде не срабатывает. Две проверки подряд.', 'host',
                             reason='запрос вышел с IP ноды {{ $labels.via }}'))
        elif c.egress == 'node':
            out.append(_rule(f'rwmon-{c.id}-direct', f'{t}: выход не с IP ноды', _direct(c.id), for_check,
                             f'{t}: выход не с IP ноды', f'{t}: выход снова с IP ноды',
                             f'Проверка «{t}» должна выходить в интернет с IP самой ноды, а вышла с другого: '
                             'трафик ушёл в чужой выход (WARP, Psiphon, каскад). Две проверки подряд.', 'host',
                             reason='запрос вышел с {{ $labels.ip }}'))
        if c.egress_country or c.egress_asn:
            want = ', '.join([*sorted(c.egress_country), *(f'AS{a}' for a in sorted(c.egress_asn))])
            out.append(_rule(f'rwmon-{c.id}-egress', f'{t}: выход не там', _exit_join(c.id, _egress_filter(c)),
                             for_check, f'{t}: выход не там', f'{t}: выход снова там, где нужно',
                             f'Проверка «{t}» вышла в интернет не там, где ждали ({want}). Страну и сеть '
                             'выхода reporter определяет по базе DB-IP Lite. Две проверки подряд.', 'host',
                             reason='вышел через {{ $labels.country }}, AS{{ $labels.asn }} {{ $labels.as_org }}'))
    return out


def xray_memory_pressure(cfg):
    """Нехватка памяти на ноде за последние 15 минут: по node_exporter — OOM killer или доступной
    памяти меньше node_mem_available_min; без node_exporter — занятая память по API панели."""
    if cfg.node_exporter_port:
        return ('max by (panel, node_uuid) (increase(node_vmstat_oom_kill[15m])) > 0\n'
                '    or on (panel, node_uuid) max by (panel, node_uuid) (min_over_time(('
                'node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)[15m:1m])) '
                f'< {cfg.node_mem_available_min:g}')
    return f'max_over_time(rwmon_node_memory_used_ratio[15m]) > {cfg.node_memory:g}'


def node_exporter_rules(cfg):
    avail = 'node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes'
    tcp_now = 'max by (panel, node_uuid) (avg_over_time(node_sockstat_TCP_inuse[5m]))'
    tcp_peak = 'max by (panel, node_uuid) (quantile_over_time(0.95, node_sockstat_TCP_inuse[1d] offset 1h))'
    mb = 1048576
    return [
        _rule('rwmon-node-exporter-down', 'Нода не отдаёт метрики', f'''
(
  (up{{job="node"}} == 0) * 0 + 1
) {NAMES}''', '10m', 'Мониторинг не получает метрики сервера ноды', 'Метрики сервера ноды снова приходят',
              'Prometheus 10 минут не может забрать node_exporter с ноды: диск, conntrack, выходы WARP и '
              'Psiphon по ней не видны. Обычно это файрвол ноды (порт 9100 открыт для старого IP '
              'мониторинга) или остановленный prometheus-node-exporter.', 'all', severity='warning'),
        # ── Ранние алерты: память, Xray, TCP (инцидент с петлёй маршрутизации между нодами) ──
        _rule('rwmon-node-memory-low', 'На ноде кончается память', f'''
(
  (max by (panel, node_uuid) ({avail}) < {cfg.node_mem_available_min:g}) * 100
) {NAMES}''', '2m', 'На ноде кончается память', 'Память на ноде снова есть',
              f'Доступной памяти (MemAvailable, кэш не в счёт) меньше {cfg.node_mem_available_min * 100:.0f}% '
              'две минуты подряд. Дальше придёт OOM killer и, скорее всего, убьёт Xray. Частая причина — '
              'лавина соединений (петля маршрутизации, атака): смотрите «Всплеск TCP-соединений» и '
              'ss -s на ноде. Порог — [alerts] node_mem_available_min.', 'all', window=600, any_value=True,
              reason='доступно {{ printf "%.0f" $values.B.Value }}% памяти'),
        _rule('rwmon-node-memory-falling', 'Память на ноде быстро тает', f'''
(
  (
    max by (panel, node_uuid) (predict_linear(node_memory_MemAvailable_bytes[15m], 1800)) < 0
    and on (panel, node_uuid) max by (panel, node_uuid) ({avail}) < 0.5
  ) * 0 + 1
  or on (panel, node_uuid)
  (max by (panel, node_uuid) (delta(rwmon_xray_rss_bytes[15m])) > {cfg.xray_rss_growth_mb:g} * {mb}) * 0 + 2
) {NAMES}''', '3m', 'Память на ноде быстро тает', 'Память на ноде перестала таять',
              'По тренду последних 15 минут доступная память закончится в ближайшие полчаса, или Xray за '
              f'15 минут вырос больше чем на {cfg.xray_rss_growth_mb:g} МБ. Это раннее предупреждение: '
              'до «кончается память» и падения Xray обычно есть время разобраться. '
              'Порог роста Xray — [alerts] xray_rss_growth_mb.', 'all', severity='warning', window=1800,
              reason='{{ if eq (printf "%.0f" $values.B.Value) "2" }}Xray быстро растёт в памяти'
                     '{{ else }}при таком темпе память кончится меньше чем за 30 минут{{ end }}'),
        _rule('rwmon-node-oom', 'OOM killer на ноде', f'''
(
  (max by (panel, node_uuid) (increase(node_vmstat_oom_kill[10m])) > 0) * 0 + 1
) {NAMES}''', '0s', 'Ядро ноды убило процесс из-за нехватки памяти', 'OOM на ноде не было 10 минут',
              'Счётчик OOM killer вырос: процессу (обычно Xray) не хватило памяти, ядро его убило. '
              'Смотреть: dmesg -T | grep -i -A2 oom.', 'all', window=900),
        _rule('rwmon-node-tcp-spike', 'Всплеск TCP-соединений на ноде', f'''
(
  (
    {tcp_now} > {cfg.tcp_spike_min:g}
    and on (panel, node_uuid) {tcp_now} > {cfg.tcp_spike_ratio:g} * {tcp_peak}
  )
  or on (panel, node_uuid)
  (max by (panel, node_uuid) (node_nf_conntrack_entries / node_nf_conntrack_entries_limit) > 0.8) * -100
) {NAMES}''', '3m', 'Всплеск TCP-соединений на ноде', 'TCP-соединений на ноде снова как обычно',
              f'TCP-сокетов на ноде больше {cfg.tcp_spike_min:g} и в {cfg.tcp_spike_ratio:g} раза больше, '
              'чем бывает в часы пик за прошлые сутки (95-й перцентиль), или таблица conntrack заполнена '
              'больше чем на 80%. Так выглядит петля маршрутизации между нодами, атака или зависшие '
              'соединения; следом обычно кончается память. Смотреть на ноде: ss -s и куда идут соединения — '
              'ss -tn state established. Пороги — [alerts] tcp_spike_min, tcp_spike_ratio.',
              'all', severity='warning', window=900, any_value=True,
              reason='{{ $s := printf "%.0f" $values.B.Value }}{{ if eq (slice $s 0 1) "-" }}'
                     'conntrack заполнен на {{ slice $s 1 }}%{{ else }}TCP-сокетов: {{ $s }}{{ end }}'),
        _rule('rwmon-egress-down', 'Выход не работает на ноде', f'''
(
  (
    max_over_time(rwmon_egress_up{{egress!="direct"}}[3m]) == 0
    unless on (panel, node_uuid) (rwmon_egress_up{{egress="direct"}} == 0)
  ) * 0 + 1
  or on (panel, node_uuid, egress)
  (
    rwmon_egress_up{{egress!="direct"}}
    and on (panel, node_uuid) (time() - rwmon_egress_timestamp_seconds > {EGRESS_STALE_SECONDS})
  ) * 0 + 2
) {NAMES}''', '3m', 'Выход не работает на ноде', 'Выход на ноде снова работает',
              'Cron rwmon-egress на ноде раз в минуту ходит в интернет через каждый выход Xray (интерфейс '
              'warp, SOCKS warp-cli 6000, SOCKS Psiphon 1080). Этот выход три минуты не отвечает, хотя '
              'напрямую нода в интернет выходит. Обычно помогает перезапуск службы этого выхода на ноде.',
              'all', severity='warning', window=600, any_value=True,
              reason='{{ $labels.egress }}{{ if eq (printf "%.0f" $values.B.Value) "2" }}: '
                     'проверка выходов на ноде не запускалась больше 5 минут (cron rwmon-egress){{ end }}'),
        _rule('rwmon-egress-not-warp', 'WARP выходит не через Cloudflare', f'''
(
  (max_over_time(rwmon_egress_cloudflare_warp{{egress=~"warp|warpcli"}}[5m]) == 0) * 0 + 1
) {NAMES}''', '5m', 'WARP на ноде выходит не через Cloudflare', 'WARP снова выходит через Cloudflare',
              'Выход WARP отвечает, но Cloudflare trace показывает warp=off: трафик идёт мимо WARP, '
              'сервисы видят IP ноды.', 'all', severity='warning', window=900,
              reason='{{ $labels.egress }}'),
    ]


def proxy_rules():
    return [
        _rule('rwmon-proxy-down', 'Прокси не отвечает', '''
(
  (max_over_time(rwmon_proxy_up[3m]) == 0) * 0
  + on (server) group_left max by (server) (rwmon_proxy_error_code)
)''', '3m', 'Прокси-аутбаунд не отвечает', 'Прокси-аутбаунд снова отвечает',
              'reporter раз в минуту подключается к каждому удалённому SOCKS/HTTP-аутбаунду из конфиг-профилей '
              '(как нода, с тем же логином) и открывает через него страницу. Этот прокси три минуты не '
              'работает. Если прокси пускает только IP нод — добавьте его тег в [proxies] exclude.',
              'all', severity='warning', window=600, any_value=True,
              reason='{{ $labels.tag }} ({{ $labels.server }}): ' + _reason_by_code(PROXY_REASONS)),
    ]


def gemini_rules(cfg):
    every = cfg.gemini_interval // 60
    return [
        # счёт неудач подряд ведёт gemini.py: rwmon_gemini_fail > 0 — сбой уже подтверждён повторами
        _rule('rwmon-gemini-down', 'Gemini не работает',
              'rwmon_host{primary="1"} * on (name) group_left () (max by (name) (rwmon_gemini_fail) > 0)', '0s',
              'Gemini не работает через хост', 'Gemini снова работает через хост',
              f'Раз в {every} мин мониторинг без аккаунта отправляет Gemini короткое сообщение через хост, как '
              'клиент. Google отказал два раза подряд, или ответа не было три раза подряд. Хост при этом '
              'работает: дело в IP выхода или в правиле маршрутизации для Gemini на ноде.', 'host',
              reason=_reason_by_code(GEMINI_REASONS)),
        _rule('rwmon-gemini-blind', 'Проверка Gemini не понимает ответы',
              '(count(rwmon_gemini_code == 4) == count(rwmon_gemini_code)) * 0 + 1', '1h',
              'Проверка Gemini не понимает ответы', 'Проверка Gemini снова понимает ответы',
              'Через все хосты приходит незнакомый ответ: скорее всего, Google поменял страницу или формат, '
              'и проверку пора обновить. Работает ли Gemini у клиентов, она сейчас не видит.',
              'all', severity='warning'),
    ]


def rules(cfg):
    # две неудачные проверки подряд: интервал + минута на опрос результата
    for_check = f'{math.ceil((cfg.check_interval + 60) / 60)}m'
    om = cfg.node_overload_minutes
    tags = promql_regex(cfg.outbound_tags)
    up = f'sum by (panel, node_uuid, tag) (increase(rwmon_node_outbound_upload_bytes{{tag=~{tags}}}[15m]))'
    down = f'sum by (panel, node_uuid, tag) (increase(rwmon_node_outbound_download_bytes{{tag=~{tags}}}[15m]))'
    r = [
        _rule('rwmon-clients-dropped', 'Клиенты пропали с ноды', f'''
(
  (
    max_over_time(rwmon_node_online_users[5m]) <= {cfg.clients_drop_max_now:g}
    and on (panel, node_uuid) avg_over_time(rwmon_node_online_users[1h] offset 10m) >= {cfg.clients_drop_min_avg:g}
    and on (panel, node_uuid) rwmon_node_connected == 1
  )
) {NAMES}''', '2m', 'Клиенты пропали с ноды', 'Клиенты вернулись на ноду',
              'Нода подключена к панели, но клиентов на ней почти не осталось, хотя час назад были. '
              'Возможна блокировка IP ноды.', 'all', any_value=True,
              reason=f'сейчас клиентов: {{{{ printf "%.0f" $values.B.Value }}}}, час назад в среднем было '
                     f'не меньше {cfg.clients_drop_min_avg:g}'),
        # uid прежнего «Xray не принимает клиентов»: история и тишина алерта сохраняются
        _rule('rwmon-xray-down', 'Хост не работает', host_down(), for_check,
              'Хост не работает', 'Хост снова работает',
              'Хост проверяется как приложение клиента: из РФ (пробы) и с сервера мониторинга — '
              'через вход и напрямую на ноду. Причина — по тому, где открывается, а где нет. '
              'Две проверки подряд. После стрелки — нода, куда ведёт хост.', 'host',
              reason=_reason_by_code(HOST_STATES)),
        *route_rules(cfg, for_check),
        _rule('rwmon-outbound-no-response', 'Аутбаунд не отвечает', f'''
(
  (
    {up} > 20480
    and on (panel, node_uuid, tag)
    {down} < 0.1 * {up}
  ) * 0 + 1
  and on (panel) (rwmon_panel_traffic_exact == 1)
) {NAMES}''', '10m', 'Аутбаунд не отвечает клиентам', 'Аутбаунд снова отвечает',
              'За 15 минут клиенты отправили запросы в этот аутбаунд, а ответов почти нет. '
              '(Работает для панелей с metrics_url — там трафик точный.)', 'all',
              severity='warning', window=1800,
              # Выключено: за аутбаундами стоят балансировщики с резервом, отказ одного выхода
              # клиентов не задевает, а отправка файла (много вверх, мало вниз) выглядит так же,
              # как поломка. Что цепочка WARP/Psiphon не работает целиком, ловят активные
              # проверки ниже. Правило остаётся в Grafana — можно включить руками.
              paused=True),
        # uid от правила прошлой версии («нет метрик панели») — оно заменяется этим
        _rule('rwmon-panel-metrics', 'Панель недоступна по API',
              '(rwmon_panel_up == 0) * 0 + 1', '5m',
              'API панели не отвечает', 'API панели снова отвечает',
              'reporter не может получить данные панели: проверьте панель, адрес api_url и токен.', 'all'),
        _rule('rwmon-panel-slow', 'Панель тормозит',
              f'(avg_over_time(rwmon_panel_process_lag_ms[5m]) > {cfg.panel_lag_ms:g}) * 0 + 1', '5m',
              'Панель тормозит', 'Панель снова работает быстро',
              f'Процесс панели дольше 5 минут отвечает с задержкой больше {cfg.panel_lag_ms:g} мс: '
              'админка, бот и выдача подписок могут подвисать. Обычно это нехватка CPU на сервере панели '
              'или тяжёлая задача (массовые изменения пользователей). Графики — Grafana, «Здоровье панелей».',
              'all', severity='warning', window=1200),
        _rule('rwmon-panel-restart', 'Процесс панели перезапустился',
              '(resets(rwmon_panel_process_uptime_seconds[15m]) > 0) * 0 + 1', '0s',
              'Процесс панели перезапустился', 'Процесс панели работает без перезапусков 15 минут',
              'Время работы процесса сбросилось в ноль. Если вы обновляли или перезапускали панель — '
              'всё в порядке. Если нет — процесс упал: docker logs --tail 100 remnawave',
              'all', severity='warning', window=1200),
        _rule('rwmon-panel-memory', 'Панель ест много памяти',
              f'(avg_over_time(rwmon_panel_process_memory_bytes[15m]) > {cfg.panel_memory_mb:g} * 1048576) * 0 + 1',
              '15m', 'Панель ест много памяти', 'Память панели в норме',
              f'Процесс панели занимает больше {cfg.panel_memory_mb:g} МБ дольше 15 минут. Если на графике '
              'память растёт день за днём — это утечка, панель скоро упадёт; поможет перезапуск '
              '(docker compose restart remnawave) и обновление панели.',
              'all', severity='warning', window=1800),
        *([_rule('rwmon-rkn-blocked', 'Блокировка РФ: адрес в списках', '(rwmon_rkn_blocked == 1)',
                 '0m', 'IP ноды или домен попал в списки блокировок РФ', 'Адрес пропал из списков блокировок РФ',
                 'Проверка cheburcheck.ru (раз в несколько часов) нашла IP ноды или домен сервиса в реестре '
                 'РКН, в заблокированной подсети или CDN. Клиенты из России, скорее всего, до него не достучатся.',
                 'all', reason='{{ $labels.why }}')]
          if cfg.rkn_enabled else []),
        *([_rule('rwmon-rkn-scan', 'Блокировка РФ: сканеры видят блок', '(rwmon_rkn_scan_blocked == 1)',
                 '0m', 'Адрес блокируют в сетях операторов РФ', 'Сканеры в сетях РФ снова открывают адрес',
                 'Сканеры cheburcheck.ru внутри сетей операторов РФ (адреса проверяются по кругу) видят '
                 'блокировку: ТСПУ, по SNI или подменой DNS. Клиенты у этих операторов, скорее всего, не '
                 'подключаются. Для домена, который стоит у хостов только в SNI, обрыв до IP его сайта '
                 'тревогой не считается: клиенты ходят на IP ноды.',
                 'all', reason='{{ $labels.why }}')]
          if cfg.rkn_enabled and cfg.rkn_token else []),
        _rule('rwmon-reporter-down', REPORTER_DOWN, '(up{job="reporter"} == 0) * 0 + 1', '3m',
              'reporter не отвечает — данные панелей не собираются', 'reporter снова работает',
              'Посмотрите журнал: docker compose logs --tail 50 reporter', 'all'),
        _rule('rwmon-hosts-unchecked', 'Хосты не проверяются', unchecked(cfg), '20m',
              'Хосты не проверяются', 'Хосты снова проверяются',
              'Хост есть в панели, но результатов проверки нет. Обычно это значит, что xray-checker '
              'не смог загрузить новый список хостов: docker compose logs --tail 30 checker',
              'all', severity='warning'),
        _rule('rwmon-panel-no-hosts', 'У панели нет хостов для проверки', '(rwmon_panel_hosts == 0) * 0 + 1',
              '30m', 'Нет хостов для проверки', 'Хосты для проверки снова есть',
              'У служебного пользователя панели нет хостов с тегами проверки (или пользователь пропал '
              'из сквадов) — проверки для этой панели не идут.', 'all', severity='warning'),
        _rule('rwmon-node-overload', 'Нода перегружена', f'''
(
  (
    (avg_over_time(rwmon_node_cpu_load5[{om}m]) > {cfg.node_load:g})
    or on (panel, node_uuid) (avg_over_time(rwmon_node_memory_used_ratio[{om}m]) > {cfg.node_memory:g}) * -100
  )
) {NAMES}''', '2m', 'Нода перегружена', 'Нагрузка на ноде снизилась',
              f'В среднем за {om} минут load average выше {cfg.node_load:g} на ядро или занято больше '
              f'{cfg.node_memory * 100:.0f}% памяти. Пороги — [alerts] node_load, node_memory, '
              'node_overload_minutes. Быстрый алерт о памяти — «На ноде кончается память».', 'all',
              severity='warning', window=max(1800, om * 120), any_value=True,
              # CPU — load average на ядро как есть (это очередь задач, а не процент занятости:
              # при steal или медленном диске он бывает 50–90 при почти пустом CPU),
              # память — процент со знаком минус (сравнение через slice: lt в Grafana 13 падает)
              reason='{{ $s := printf "%.1f" $values.B.Value }}{{ if eq (slice $s 0 1) "-" }}'
                     'занято {{ slice $s 1 }}% памяти{{ else }}load average {{ $s }} на ядро{{ end }}'),
        # Только падение при нехватке памяти: панель перезапускает Xray при каждой правке
        # конфиг-профиля, поэтому число перезапусков само по себе ничего не значит.
        _rule('rwmon-xray-restarts', 'Xray на ноде упал из-за нехватки памяти', f'''
(
  (
    (resets(rwmon_node_xray_uptime_seconds[10m]) > 0)
    and on (panel, node_uuid)
    (
      {xray_memory_pressure(cfg)}
    )
  ) * 0 + 1
) {NAMES}''', '0s', 'Xray на ноде упал из-за нехватки памяти', 'Xray на ноде работает без падений',
              'Xray на ноде перезапустился, а перед этим на ноде кончалась память (или сработал OOM killer): '
              'скорее всего, он упал, а не перезапущен панелью. Обычные перезапуски после правки '
              'конфиг-профиля этот алерт не вызывают. Смотреть: docker logs --tail 100 remnanode, '
              'dmesg -T | grep -i oom.', 'all', window=1200),
        *([_rule('rwmon-geodata-stale', 'Geo-базы не обновляются', f'''
(
  (time() - min by (panel, node_uuid) (rwmon_geodata_mtime_seconds > 0)) / 86400 > {GEODATA_STALE_DAYS}
) {NAMES}''', '30m', 'Geo-базы на ноде не обновляются', 'Geo-базы на ноде снова свежие',
                 f'geoip.dat или geosite.dat на ноде старше {GEODATA_STALE_DAYS} суток. Базы обновляет ядро Xray '
                 'по блоку geodata в конфиг-профиле панели: проверьте, что блок на месте и что нода видит '
                 'GitHub (docker logs remnanode | grep -i geodata).',
                 'all', severity='warning', window=3600, any_value=True,
                 reason='{{ printf "%.0f" $values.B.Value }} дн. без обновления')]
          if cfg.node_exporter_port else []),
        *(node_exporter_rules(cfg) if cfg.node_exporter_port else []),
        *(proxy_rules() if cfg.proxies_enabled else []),
        *(gemini_rules(cfg) if cfg.gemini_enabled else []),
        *([_rule('rwmon-probe-down', 'Проба из РФ молчит',
                 '(max by (probe) (rwmon_ru_probe_up) == 0) * 0 + 1', '10m',
                 'Проба из РФ не присылает результаты', 'Проба из РФ снова работает',
                 'Проба на сервере в РФ давно не присылала результаты проверки хостов. Пока она молчит, '
                 'итог по хостам считается по другим пробам, а если молчат все — только по серверу '
                 'мониторинга. Причина — сервер пробы, её контейнеры (docker compose ps в /opt/rwmon-probe/probe) '
                 f'или файрвол сервера мониторинга (порт {cfg.ru_port} для IP пробы).',
                 'all', severity='warning')] if cfg.probes else []),
        _rule('rwmon-site-down', 'Сайт не открывается', 'rwmon_site_status_code and (rwmon_site_up == 0)', '3m',
              'Сайт не открывается', 'Сайт снова открывается',
              'Страница не отвечает или отдаёт код ошибки (4xx/5xx); если задан keyword — его нет на странице. '
              'Код ответа — в Grafana, таблица «Сайты». Проверка с сервера мониторинга.',
              'all', any_value=True,
              reason='{{ $c := printf "%.0f" $values.B.Value }}{{ if eq $c "0" }}нет ответа'
                     '{{ else if eq $c "200" }}ответ 200, но на странице нет ключевого слова'
                     '{{ else }}ответ HTTP {{ $c }}{{ end }}'),
        _rule('rwmon-site-down-ru', 'Сайт не открывается из РФ',
              '(max by (site) (probe_success{kind="http"}) == 0) * 0 + 1', '5m',
              'Сайт не открывается из РФ', 'Сайт снова открывается из РФ',
              'Ни одна проба из РФ не может открыть страницу.', 'all'),
        _rule('rwmon-site-cert', 'Сертификат скоро истекает',
              # last_over_time: пока сайт не отвечает или reporter перезапускается, срок прежний;
              # сайт, убранный из config.toml, через час из алерта уходит
              '((last_over_time(rwmon_site_cert_expiry_timestamp_seconds[1d]) - time()) / 86400) < 14 '
              'and on (site) last_over_time(rwmon_site_up[1h])', '1h',
              'Сертификат истекает меньше чем через 14 дней', 'Сертификат обновлён',
              'Проверьте автопродление сертификата (certbot / acme.sh).', 'all', severity='warning',
              labels={'repeat': 'daily'}, any_value=True,
              reason='{{ $s := printf "%.0f" $values.B.Value }}{{ if eq (slice $s 0 1) "-" }}сертификат уже истёк{{ else }}осталось '
                     '{{ printf "%.0f" $values.B.Value }} дн.{{ end }}'),
        _rule('rwmon-checker-down', 'Не работает проверка хостов', '(up{job="xray-checker"} == 0) * 0 + 1', '5m',
              'Контейнер проверки хостов не отвечает', 'Проверка хостов снова работает',
              'docker compose logs --tail 50 checker', 'all',
              severity='warning'),
    ]
    return {'apiVersion': 1, 'groups': [{'orgId': 1, 'name': 'remnawave', 'folder': 'Remnawave',
                                         'interval': '1m', 'rules': r}]}


def receivers(cfg):
    """Контакт Telegram на каждый разный чат: {ключ чата: (имя, uid, telegram)}.
    Первый — с именем и uid как в версии для одной панели, чтобы Grafana обновила
    существующий контакт, а не создала второй."""
    out = {}
    for p in cfg.panels:
        key = p.telegram.key
        if key not in out:
            if not out:
                out[key] = ('telegram', 'rwmon-telegram', p.telegram)
            else:
                out[key] = (f'telegram-{p.id}', f'rwmon-tg-{p.id}', p.telegram)
    return out


BOT_REPEAT_MINUTES = 30     # с ботом Grafana повторяет часто, а как часто напоминать в чат — решает бот


DIRECT = 'rwmon-direct'     # чаты напрямую из Grafana, мимо reporter
REPORTER_DOWN = 'reporter не отвечает'


def _telegram(uid, token, chat, topic):
    settings = {'bottoken': token, 'chatid': chat, 'parse_mode': 'HTML', 'disable_web_page_preview': True,
                'message': '{{ template "rwmon.message" . }}'}
    if topic:
        settings['message_thread_id'] = topic
    return {'uid': uid, 'type': 'telegram', 'disableResolveMessage': False, 'settings': settings}


def contact_points(cfg):
    if cfg.bot:                 # алерты принимает reporter и рассылает их своим ботом, с кнопками
        return {'apiVersion': 1, 'contactPoints': [{'orgId': 1, 'name': 'rwmon-bot', 'receivers': [{
            'uid': 'rwmon-bot', 'type': 'webhook', 'disableResolveMessage': False,
            'settings': {'url': f'http://127.0.0.1:{cfg.reporter_port}/alert', 'httpMethod': 'POST'}}]},
            # «reporter не отвечает» через сам reporter не дойдёт — это сообщение Grafana шлёт сама
            {'orgId': 1, 'name': DIRECT, 'receivers': [
                _telegram(f'{DIRECT}-{i}', cfg.bot.token, chat, topic)
                for i, (chat, topic) in enumerate(dict.fromkeys((t.chat_id, t.topic_id) for t in cfg.chats()), 1)]}]}
    items = []
    for name, uid, tg in receivers(cfg).values():
        items.append({'orgId': 1, 'name': name, 'receivers': [_telegram(uid, tg.bot_token, tg.chat_id, tg.topic_id)]})
    return {'apiVersion': 1, 'contactPoints': items}


def policies(cfg):
    """Каждый алерт — во все чаты: у каждой панели свой админ, но видеть состояние всех
    серверов полезно всем. Хост, общий для двух панелей, даёт один алерт (строка primary="1"),
    поэтому в каждый чат приходит одно сообщение, а не два.
    Пока алерт горит, он повторяется раз в repeat_minutes; правила с меткой
    repeat=daily (сертификат) — раз в сутки."""
    daily = [{'object_matchers': [['repeat', '=', 'daily']], 'repeat_interval': '24h'}]
    if cfg.bot:
        return {'apiVersion': 1, 'policies': [{
            'orgId': 1, 'receiver': 'rwmon-bot',
            'group_by': ['grafana_folder', 'alertname'],
            'group_wait': '30s', 'group_interval': '2m', 'repeat_interval': f'{BOT_REPEAT_MINUTES}m',
            'routes': [{'receiver': DIRECT, 'object_matchers': [['alertname', '=', REPORTER_DOWN]],
                        'repeat_interval': f'{cfg.repeat_minutes}m'}] + daily}]}
    rcv = receivers(cfg)
    routes = [{'receiver': name, 'object_matchers': [['alertname', '=~', '.+']], 'continue': True,
               'routes': daily} for name, _, _ in rcv.values()]
    return {'apiVersion': 1, 'policies': [{
        'orgId': 1, 'receiver': routes[0]['receiver'],
        'group_by': ['grafana_folder', 'alertname'],
        'group_wait': '30s', 'group_interval': '2m', 'repeat_interval': f'{cfg.repeat_minutes}m',
        'routes': routes}]}


def templates(cfg):
    with open(os.path.join(SRC, 'grafana', 'telegram.tmpl'), encoding='utf-8') as f:
        text = f.read()
    text = text[text.index('{{ define'):]                     # без поясняющего комментария
    text = text.replace('__MULTI__', 'true' if cfg.multi else 'false')
    return {'apiVersion': 1, 'templates': [{'orgId': 1, 'name': 'rwmon', 'template': text}]}


# ── xray-checker ─────────────────────────────────────────────

def _sh(v):
    return "'" + str(v).replace("'", "'\\''") + "'"


def checker_env(cfg, check, port, xray_port, url):
    """Переменные одного процесса xray-checker (читаются через `. файл` в sh)."""
    env = {
        'TZ': 'UTC',
        # «Подключение» проверяет и лёгкие хосты, проверки маршрутов — только полные,
        # у каждой свой список: только хосты, которым она нужна
        'SUBSCRIPTION_URL': f'file:///links/monitor-{check}.txt',
        'SUBSCRIPTION_UPDATE': 'true',
        'SUBSCRIPTION_UPDATE_INTERVAL': '300',
        'PROXY_CHECK_INTERVAL': cfg.check_interval,
        'PROXY_TIMEOUT': '20',
        'PROXY_CHECK_ATTEMPTS': cfg.check_attempts,
        'PROXY_CHECK_RETRY_DELAY': cfg.check_retry_delay,
        'PROXY_CHECK_CONCURRENCY': cfg.check_concurrency,
        'METRICS_HOST': '127.0.0.1',
        'METRICS_PORT': port,
        'XRAY_START_PORT': xray_port,
        'LOG_LEVEL': 'warn',
    }
    if check in ('xray', 'entry'):
        env.update(PROXY_CHECK_METHOD='status', PROXY_STATUS_CHECK_URL=url)
    else:
        env.update(PROXY_CHECK_METHOD='ip', PROXY_IP_CHECK_URL=url)
    return ''.join(f'{k}={_sh(v)}\n' for k, v in env.items())


def dashboard(cfg):
    """Дашборд под набор проверок из config.toml: grafana/dashboard.py с этим набором.
    Не вышло (старый dashboard.py) — готовый JSON из репозитория."""
    import importlib.util
    path = os.path.join(SRC, 'grafana', 'dashboard.py')
    try:
        spec = importlib.util.spec_from_file_location('rwmon_dashboard', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        checks = [(c.id, c.title) for c in cfg.route_checks]
        return mod.build(checks, servers=bool(cfg.node_exporter_port), probes=[p.name for p in cfg.probes],
                         scanners=bool(cfg.rkn_enabled and cfg.rkn_token), gemini=cfg.gemini_enabled)
    except Exception as e:
        print(f'дашборд не собран из {path} ({e!r}) — беру готовый из репозитория')
        with open(os.path.join(SRC, 'grafana', 'dashboards', 'remnawave-overview.json'), encoding='utf-8') as f:
            return json.load(f)


def render(cfg):
    if os.path.isdir(OUT):
        for name in os.listdir(OUT):
            shutil.rmtree(os.path.join(OUT, name), ignore_errors=True)
    # пароли проб: читает только Prometheus (он работает как nobody, uid 65534)
    _write('prometheus/prometheus.yml', prometheus(cfg), mode=0o600 if cfg.probes else 0o644,
           owner=65534 if cfg.probes else None)
    for p in cfg.probes:                 # сертификаты проб — для проверки в tls_config (ca_file)
        if p.ca:
            _write(f'prometheus/probe-{p.name}.crt', p.ca_pem)
    _write('grafana/datasources/prometheus.yml', {'apiVersion': 1, 'datasources': [{
        'name': 'Prometheus', 'uid': DS, 'type': 'prometheus', 'access': 'proxy',
        'url': f'http://127.0.0.1:{cfg.prometheus_port}', 'isDefault': True, 'editable': False,
        'jsonData': {'timeInterval': '30s'}}]})
    _write('grafana/dashboards/dashboards.yml', {'apiVersion': 1, 'providers': [{
        'name': 'remnawave-monitoring', 'folder': 'Remnawave', 'type': 'file',
        'disableDeletion': True, 'allowUiUpdates': False,
        'options': {'path': '/etc/rwmon/grafana/dashboards/files'}}]})
    _write('grafana/dashboards/files/remnawave-overview.json', dashboard(cfg))
    _write('grafana/alerting/rules.yml', rules(cfg))
    # токены ботов: читать может только Grafana (группа root), а не контейнеры проверок
    _write('grafana/alerting/contact-points.yml', contact_points(cfg), mode=0o640)
    _write('grafana/alerting/policies.yml', policies(cfg))
    _write('grafana/alerting/templates.yml', templates(cfg))
    urls = {'xray': cfg.url_xray, 'entry': cfg.url_xray, **{c.id: c.url for c in cfg.route_checks}}
    for check, _, port, xray_port in checkers(cfg):
        _write(f'checkers/{check}.env', checker_env(cfg, check, port, xray_port, urls[check]))
    os.makedirs(os.path.join(OUT, 'grafana', 'plugins'), exist_ok=True)
    for d, _, _ in os.walk(OUT):
        os.chmod(d, 0o755)
    print('конфиги Prometheus и Grafana собраны для панелей: ' +
          ', '.join(f'{p.title} ({p.id})' for p in cfg.panels))
