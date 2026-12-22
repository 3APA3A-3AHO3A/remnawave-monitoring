"""Настройки: config.toml (панели, Telegram, проверки) + немного переменных окружения
от docker compose (порты, пути)."""
import base64
import ipaddress
import os
import re
import tomllib
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

CONFIG_PATH = os.environ.get('RWMON_CONFIG', '/config/config.toml')


class ConfigError(SystemExit):
    pass


@dataclass
class Telegram:
    bot_token: str
    chat_id: str
    topic_id: str = ''

    @property
    def key(self):
        return (self.bot_token, self.chat_id, self.topic_id)


@dataclass
class Bot:
    """Свой бот мониторинга: алерты с кнопками, /status, /mutes, /settings.
    Отдельный от бота панели и других сервисов: кнопки бот получает через getUpdates,
    а два слушателя одного бота отнимают друг у друга нажатия."""
    token: str
    admins: set                 # Telegram ID, кому можно нажимать кнопки и команды
    timezone: str = 'UTC'       # для тихих часов


@dataclass
class Panel:
    id: str                    # латиницей: main, reserve — попадает в метки
    title: str                 # как подписывать в сообщениях и на графиках
    api_url: str
    api_token: str
    headers: dict
    monitor_user: str
    host_tag: str
    host_tag_lite: str
    host_suffix: str           # добавляется к названиям хостов этой панели
    metrics_url: str           # /metrics панели — точный трафик (необязательно)
    metrics_user: str
    metrics_password: str
    exclude_nodes: set         # имена или теги нод (в нижнем регистре)
    geocheck_exclude: set
    telegram: Telegram
    host_exit: dict = field(default_factory=dict)   # название хоста → куда ведёт (нода), для алертов
    # название ноды → её публичный IP, если в панели у неё внутренний адрес (нода на сервере самой
    # панели: 172.18.0.1) — для node_exporter и чтобы хосты узнавали свою ноду
    node_address: dict = field(default_factory=dict)
    # Теги-исключения: хост с host_tag, но без WARP или Psiphon на ноде — эту проверку пропускаем
    host_tag_no_warp: str = 'MONITORING_NO_WARP'
    host_tag_no_psiphon: str = 'MONITORING_NO_PSIPHON'

    # Хосты, которые не проверять, по названию. Нужно в основном при host_tag = "*"
    exclude_hosts: set = field(default_factory=set)

    def skip_tags(self, checks=()):
        """Тег-исключение → какую проверку он отключает. У проверок, собранных из старых
        настроек, тег берётся из host_tag_no_warp / host_tag_no_psiphon панели."""
        out = {}
        for c in checks:
            tag = c.skip_tag
            if c.legacy:
                tag = getattr(self, f'host_tag_no_{c.id}', tag)
            if tag:
                out[tag] = c.id
        return out


# Метки rwmon_host и правил, с которыми не должен совпасть id проверки маршрута:
# id становится меткой rwmon_host (warp="1"), именем файла и контейнерного процесса.
RESERVED_IDS = {'xray', 'entry', 'ru', 'ruclient', 'ru_via', 'probe', 'state', 'panel', 'panel_title', 'host', 'name', 'lite', 'address', 'owner', 'primary',
                'exit', 'via', 'check', 'job', 'instance', 'ip', 'node', 'node_uuid', 'node_name',
                'protocol', 'stable_id', 'severity', 'scope', 'repeat', 'reason'}
MAX_ROUTE_CHECKS = 8          # порты метрик 2113–2120, порты Xray 22000–29999


@dataclass
class RouteCheck:
    """Проверка маршрута: что открыть через хост и где должен оказаться выход.
    Встроенная проверка «Подключение» (xray) сюда не входит."""
    id: str                     # латиницей: warp, psiphon, usa — метка, файл, процесс
    title: str                  # как подписывать: «WARP», «Каскад в США»
    url: str                    # адрес, который роутинг нод отправляет в нужный выход
    egress: str = ''            # '' — достаточно, что открылось; other — не с IP ноды; node — с IP ноды
    egress_country: set = field(default_factory=set)   # страны выхода (ISO, верхний регистр)
    egress_asn: set = field(default_factory=set)       # сети выхода (номера AS)
    profiles: set = field(default_factory=set)         # профили нод (имя или UUID, нижний регистр)
    hosts: set = field(default_factory=set)            # названия хостов
    skip_tag: str = ''          # тег хоста, который снимает с него эту проверку
    alert: str = ''             # пояснение к алерту (Grafana, карточка правила)
    legacy: bool = False        # собрана из старых [checks] url_warp / url_psiphon

    def applies(self, host, profile_names):
        """Нужна ли проверка полному хосту: по названию, по профилю его ноды;
        без profiles и hosts — всем полным хостам."""
        if not self.profiles and not self.hosts:
            return True
        if host in self.hosts:
            return True
        return bool(self.profiles & {str(n).lower() for n in profile_names if n})


@dataclass
class Site:
    name: str                  # как подписывать: «Сайт», «Панель 2»
    url: str
    keyword: str = ''          # если задано — страница должна содержать этот текст
    any_status: bool = False   # любой HTTP-ответ (даже 404/502) = сервер жив


@dataclass
class Probe:
    """Проба на сервере в РФ (папка probe/): проверка хостов как клиент из России
    (xray-checker) и blackbox exporter для сайтов."""
    name: str
    url: str                   # https://IP:9115
    user: str = ''
    password: str = ''
    ca: str = ''               # сертификат пробы (base64 DER из install.sh): Prometheus проверяет, что это она

    @property
    def ca_pem(self):
        """Сертификат пробы в PEM для tls_config Prometheus; '' — не задан."""
        if not self.ca:
            return ''
        body = '\n'.join(self.ca[i:i + 64] for i in range(0, len(self.ca), 64))
        return f'-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n'

    @property
    def host(self):
        """Адрес сервера пробы из url: хосты, которые ведут на него самого, из РФ
        не проверяются (их проверяет сервер мониторинга)."""
        hostport = self.url.partition('://')[2]
        if hostport.startswith('['):
            return hostport[1:].partition(']')[0]
        return hostport.rpartition(':')[0] if ':' in hostport else hostport


@dataclass
class Config:
    panels: list
    report_time: tuple = (15, 0)
    geocheck_time: tuple = (14, 30)
    check_interval: int = 300
    check_attempts: int = 3         # попыток внутри одной проверки
    check_retry_delay: int = 5      # пауза между попытками, секунд
    check_concurrency: int = 20     # сколько хостов проверять одновременно
    url_xray: str = 'https://www.google.com/generate_204'
    url_warp: str = 'https://icanhazip.com'
    url_psiphon: str = 'http://ip-api.com/line/?fields=query'
    route_checks: list = field(default_factory=list)   # [RouteCheck]: [[check]] или старые url_*
    clients_drop_min_avg: float = 3
    clients_drop_max_now: float = 1
    panel_lag_ms: float = 200       # «панель тормозит»: задержка процесса, мс
    panel_memory_mb: float = 1024   # «панель ест много памяти»: RSS процесса, МБ
    node_load: float = 0.9          # «нода перегружена»: load5 на ядро
    node_memory: float = 0.9        # «нода перегружена»: доля занятой памяти
    node_overload_minutes: int = 15 # сколько минут держится перегрузка, прежде чем алерт
    # ранние алерты по node_exporter ([node_exporter] port): память, Xray, TCP
    node_mem_available_min: float = 0.15  # «кончается память»: доля доступной памяти (MemAvailable)
    xray_rss_growth_mb: float = 500       # «память быстро тает»: рост Xray за 15 минут, МБ
    tcp_spike_min: float = 5000           # «всплеск TCP»: не меньше стольких сокетов…
    tcp_spike_ratio: float = 2            # …и во столько раз больше пика (p95) за прошлые сутки
    # [proxies] — удалённые SOCKS/HTTP-аутбаунды из конфиг-профилей проверяются с сервера мониторинга
    proxies_enabled: bool = True
    proxies_interval: int = 60
    proxies_exclude: list = field(default_factory=list)  # теги аутбаундов или адреса host:port
    # [gemini] — отвечает ли Gemini через каждый хост (gemini.py)
    gemini_enabled: bool = False
    gemini_interval: int = 1800                          # секунд между проверками одного хоста
    gemini_exclude: set = field(default_factory=set)     # названия хостов
    outbound_tags: list = field(default_factory=lambda: ['psiphon-out', 'WARP'])
    repeat_minutes: int = 60        # как часто напоминать о том, что всё ещё не работает
    bad_countries: set = field(default_factory=lambda: {'RU', 'BY'})
    routed_services: list = field(default_factory=list)   # сервисы, которые идут не напрямую с IP ноды
    attach_images: bool = True
    short_minutes: int = 2          # сбои короче — в сводке одной строкой «и ещё N коротких»
    panel_down_minutes: int = 5     # API панели: меньше — не сбой (перезагрузка, DNS)
    healthcheck_url: str = ''
    sites: list = field(default_factory=list)
    probes: list = field(default_factory=list)
    # порт на сервере мониторинга, куда пробы из РФ приходят за списком хостов и с результатами
    ru_port: int = 9116
    ru_legacy: bool = False         # в config.toml остался [ru] от версий 2.x — он больше не нужен
    # [rkn] — IP нод и домены по спискам блокировок РФ через cheburcheck.ru
    rkn_enabled: bool = False
    rkn_interval: int = 6 * 3600          # секунд между проверками
    rkn_extra: list = field(default_factory=list)  # ещё домены/IP сверх найденных автоматически
    rkn_exclude: list = field(default_factory=list)  # что не проверять: IP, домены или названия нод
    rkn_token: str = ''                   # API-токен cheburcheck: сканеры в сетях операторов РФ
    rkn_probe_interval: int = 30 * 60     # секунд между проверками сканерами (по одному адресу)
    # [node_exporter] — порт node_exporter на нодах; 0 — не собирать (графики «Серверы нод»)
    node_exporter_port: int = 0
    bot: object = None              # Bot или None — тогда алерты шлёт сама Grafana, без кнопок
    # из окружения
    data_dir: str = '/data'
    links_file: str = '/links/monitor.txt'
    links_file_xray: str = '/links/monitor-xray.txt'
    prometheus_url: str = 'http://127.0.0.1:9090'
    prometheus_port: int = 9090
    reporter_port: int = 9105
    poll_interval: int = 30
    links_interval: int = 600

    @property
    def multi(self):
        return len(self.panels) > 1

    def panel(self, pid):
        return next((p for p in self.panels if p.id == pid), None)

    def route_check(self, cid):
        return next((c for c in self.route_checks if c.id == cid), None)

    def chats(self):
        """Все разные чаты/топики панелей — для общих сообщений."""
        seen, out = set(), []
        for p in self.panels:
            if p.telegram.key not in seen:
                seen.add(p.telegram.key)
                out.append(p.telegram)
        return out


def _time(value, name):
    m = re.fullmatch(r'(\d{1,2}):(\d{2})', str(value).strip())
    if not m or int(m[1]) > 23 or int(m[2]) > 59:
        raise ConfigError(f'config.toml: {name} = "{value}" — нужно время ЧЧ:ММ (UTC)')
    return int(m[1]), int(m[2])


def _host_exit(value, where):
    """host_exit = { "Relay 1" = "Node 1 · Основная" } — куда ведёт хост, если по адресу этого не понять
    (хост через Cloudflare или промежуточный сервер)."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f'config.toml: {where}: host_exit — таблица вида {{ "Relay 1" = "Node 1" }}')
    return {str(k).strip(): str(v).strip() for k, v in value.items() if str(k).strip() and str(v).strip()}


def _node_address(value, where):
    """node_address = { "Panel" = "203.0.113.10" } — публичный IP ноды с внутренним адресом в панели."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f'config.toml: {where}: node_address — таблица вида {{ "Panel" = "203.0.113.10" }}')
    out = {}
    for k, v in value.items():
        k, v = str(k).strip(), str(v).strip()
        try:
            ipaddress.ip_address(v)
        except ValueError:
            raise ConfigError(f'config.toml: {where}: node_address — «{v}» у «{k}» не IP-адрес') from None
        if k:
            out[k] = v
    return out


def _lower_set(values):
    return {str(v).strip().lower() for v in values or [] if str(v).strip()}


def _telegram(section, where, default=None):
    """Telegram панели; чего нет в блоке панели — берётся из общего [telegram]."""
    section = section or {}
    d = default or Telegram('', '', '')
    token = str(section.get('bot_token') or d.bot_token).strip()
    chat = str(section.get('chat_id') or d.chat_id).strip()
    if 'topic_id' in section:
        topic = str(section.get('topic_id') or '').strip()
    else:
        topic = d.topic_id if chat == d.chat_id else ''
    if not token or not chat:
        raise ConfigError(f'config.toml: в {where} не заданы bot_token и chat_id Telegram')
    return Telegram(token, chat, topic)


def parse(data, env=os.environ):
    tg_default = _telegram(data['telegram'], '[telegram]') if data.get('telegram') else None
    panels_raw = data.get('panel') or []
    if not panels_raw:
        raise ConfigError('config.toml: нет ни одной панели — добавьте блок [[panel]]')

    panels, ids = [], set()
    for i, p in enumerate(panels_raw):
        where = f'[[panel]] №{i + 1}'
        pid = str(p.get('id', '')).strip()
        if not re.fullmatch(r'[a-z0-9_-]{1,20}', pid):
            raise ConfigError(f'config.toml: {where}: id должен быть латиницей, например "main"')
        if pid in ids:
            raise ConfigError(f'config.toml: id "{pid}" встречается дважды')
        ids.add(pid)
        for key in ('api_url', 'api_token'):
            if not str(p.get(key, '')).strip():
                raise ConfigError(f'config.toml: {where} ({pid}): не заполнено {key}')
        title = str(p.get('title') or pid).strip()
        default_suffix = '' if i == 0 else f' · {title}'
        panels.append(Panel(
            id=pid,
            title=title,
            api_url=str(p['api_url']).strip().rstrip('/'),
            api_token=str(p['api_token']).strip(),
            headers={str(k): str(v) for k, v in (p.get('headers') or {}).items()},
            monitor_user=str(p.get('monitor_user', 'monitoring')).strip(),
            host_tag=str(p.get('host_tag', 'MONITORING')).strip(),
            host_tag_lite=str(p.get('host_tag_lite', 'MONITORING_LITE')).strip(),
            host_suffix=str(p.get('host_suffix', default_suffix)),
            metrics_url=str(p.get('metrics_url', '')).strip(),
            metrics_user=str(p.get('metrics_user', '')).strip(),
            metrics_password=str(p.get('metrics_password', '')),
            exclude_nodes=_lower_set(p.get('exclude_nodes')),
            geocheck_exclude=_lower_set(p.get('geocheck_exclude')),
            telegram=_telegram(p.get('telegram'), f'{where} ({pid})', tg_default),
            host_exit=_host_exit(p.get('host_exit'), f'{where} ({pid})'),
            node_address=_node_address(p.get('node_address'), f'{where} ({pid})'),
            exclude_hosts=_str_set(p.get('exclude_hosts'), f'{where} ({pid})', 'exclude_hosts'),
            host_tag_no_warp=str(p.get('host_tag_no_warp', 'MONITORING_NO_WARP')).strip(),
            host_tag_no_psiphon=str(p.get('host_tag_no_psiphon', 'MONITORING_NO_PSIPHON')).strip(),
        ))
    empty = [p.id for p in panels if not p.host_suffix]
    if len(empty) > 1:
        raise ConfigError('config.toml: host_suffix пустой у нескольких панелей '
                          f'({", ".join(empty)}) — хосты разных панелей будет не различить')

    sch, chk, al, geo, rep = (data.get(k) or {} for k in ('schedule', 'checks', 'alerts', 'geocheck', 'report'))
    px = data.get('proxies') or {}
    gm = data.get('gemini')

    def num(section, key, default, where, minimum=0, kind=int):
        try:
            v = kind(section.get(key, default))
        except (TypeError, ValueError):
            raise ConfigError(f'config.toml: [{where}] {key} — нужно число') from None
        if v < minimum:
            raise ConfigError(f'config.toml: [{where}] {key} должно быть не меньше {minimum}')
        return v

    report_time = _time(sch.get('report_time', '15:00'), 'report_time')
    geocheck_time = _time(sch.get('geocheck_time', '14:30'), 'geocheck_time')
    if geocheck_time >= report_time:
        raise ConfigError('config.toml: geocheck_time должно быть раньше report_time — '
                          'иначе в сводку не попадёт сегодняшний GeoCheck')
    return Config(
        panels=panels,
        report_time=report_time,
        geocheck_time=geocheck_time,
        check_interval=num(chk, 'interval', 300, 'checks', minimum=60),
        check_attempts=num(chk, 'attempts', 3, 'checks', minimum=1),
        check_retry_delay=num(chk, 'retry_delay', 5, 'checks'),
        check_concurrency=num(chk, 'concurrency', 20, 'checks'),
        url_xray=chk.get('url_xray', Config.url_xray),
        url_warp=chk.get('url_warp', Config.url_warp),
        url_psiphon=chk.get('url_psiphon', Config.url_psiphon),
        route_checks=_route_checks(data.get('check'), chk, panels_raw),
        clients_drop_min_avg=num(al, 'clients_drop_min_avg', 3, 'alerts', kind=float),
        clients_drop_max_now=num(al, 'clients_drop_max_now', 1, 'alerts', kind=float),
        panel_lag_ms=num(al, 'panel_lag_ms', 200, 'alerts', minimum=1, kind=float),
        panel_memory_mb=num(al, 'panel_memory_mb', 1024, 'alerts', minimum=64, kind=float),
        node_load=num(al, 'node_load', 0.9, 'alerts', minimum=0.1, kind=float),
        node_memory=num(al, 'node_memory', 0.9, 'alerts', minimum=0.1, kind=float),
        node_overload_minutes=num(al, 'node_overload_minutes', 15, 'alerts', minimum=5),
        node_mem_available_min=num(al, 'node_mem_available_min', 0.15, 'alerts', minimum=0.01, kind=float),
        xray_rss_growth_mb=num(al, 'xray_rss_growth_mb', 500, 'alerts', minimum=50, kind=float),
        tcp_spike_min=num(al, 'tcp_spike_min', 5000, 'alerts', minimum=100, kind=float),
        tcp_spike_ratio=num(al, 'tcp_spike_ratio', 2, 'alerts', minimum=1.2, kind=float),
        proxies_enabled=bool(px.get('enabled', True)),
        proxies_interval=num(px, 'interval', 60, 'proxies', minimum=30),
        proxies_exclude=[str(x) for x in px.get('exclude', [])],
        gemini_enabled=gm is not None and bool(gm.get('enabled', True)),
        gemini_interval=60 * num(gm or {}, 'interval_minutes', 30, 'gemini', minimum=10),
        gemini_exclude={str(x) for x in (gm or {}).get('exclude', [])},
        outbound_tags=[str(t) for t in al.get('outbound_tags', ['psiphon-out', 'WARP'])],
        repeat_minutes=num(al, 'repeat_minutes', 60, 'alerts', minimum=10),
        bad_countries={str(c).upper() for c in geo.get('bad_countries', ['RU', 'BY'])},
        routed_services=[str(s) for s in geo.get('routed_services', [])],
        attach_images=bool(geo.get('attach_images', True)),
        short_minutes=num(rep, 'short_minutes', 2, 'report'),
        panel_down_minutes=num(rep, 'panel_down_minutes', 5, 'report'),
        healthcheck_url=str((data.get('healthcheck') or {}).get('ping_url', '')).strip(),
        sites=_sites(data.get('site') or []),
        probes=_probes(data.get('probe') or []),
        ru_port=num(chk, 'ru_port', 9116, 'checks', minimum=1),
        ru_legacy='ru' in data,
        **_rkn(data.get('rkn') or {}),
        node_exporter_port=_node_exporter(data.get('node_exporter') or {}),
        bot=_bot(data.get('bot')),
        data_dir=env.get('DATA_DIR', '/data'),
        links_file=env.get('LINKS_FILE', '/links/monitor.txt'),
        links_file_xray=env.get('LINKS_FILE_XRAY', '/links/monitor-xray.txt'),
        prometheus_url=env.get('PROMETHEUS_URL', 'http://127.0.0.1:9090').rstrip('/'),
        prometheus_port=int(env.get('PROMETHEUS_PORT', 9090)),
        reporter_port=int(env.get('REPORTER_PORT', 9105)),
    )


def legacy_route_checks(chk):
    """Проверки из настроек версий 1.x: WARP и Psiphon с адресами из [checks]."""
    return [
        RouteCheck(id='warp', title='WARP', url=str(chk.get('url_warp', Config.url_warp)).strip(),
                   egress='other', skip_tag='MONITORING_NO_WARP', legacy=True,
                   alert='Через ноду не открывается адрес, который она отправляет в WARP.'),
        RouteCheck(id='psiphon', title='Psiphon', url=str(chk.get('url_psiphon', Config.url_psiphon)).strip(),
                   egress='other', skip_tag='MONITORING_NO_PSIPHON', legacy=True,
                   alert='Через ноду не открывается адрес, который она отправляет в Psiphon: '
                         'Gemini на этой ноде не работает.'),
    ]


def _str_set(value, where, key, upper=False, lower=False):
    if value is None:
        return set()
    if isinstance(value, str) or not isinstance(value, list):
        raise ConfigError(f'config.toml: {where}: {key} — список, например ["a", "b"]')
    out = {str(v).strip() for v in value if str(v).strip()}
    return {v.upper() for v in out} if upper else {v.lower() for v in out} if lower else out


LEGACY_KEYS = ('url_warp', 'url_psiphon')
LEGACY_TAGS = ('host_tag_no_warp', 'host_tag_no_psiphon')


def _route_checks(items, chk, panels=()):
    """[[check]] — проверки маршрутов. Нет ни одного блока — проверок маршрутов нет.
    Настройки 1.x узнаются по своим полям (url_warp, url_psiphon, host_tag_no_*):
    у них работают прежние WARP и Psiphon."""
    if items is None:
        if any(k in chk for k in LEGACY_KEYS) or any(k in p for p in panels for k in LEGACY_TAGS):
            return legacy_route_checks(chk)
        return []
    if not isinstance(items, list):
        raise ConfigError('config.toml: [[check]] — блоки проверок, каждый начинается с [[check]]')
    if len(items) > MAX_ROUTE_CHECKS:
        raise ConfigError(f'config.toml: проверок [[check]] больше {MAX_ROUTE_CHECKS}')
    out, ids = [], set()
    for i, c in enumerate(items):
        cid = str(c.get('id', '')).strip()
        where = f'[[check]] №{i + 1}' + (f' ({cid})' if cid else '')
        if not re.fullmatch(r'[a-z][a-z0-9_]{0,19}', cid):
            raise ConfigError(f'config.toml: {where}: id латиницей с маленькой буквы, например "warp"')
        if cid in RESERVED_IDS:
            raise ConfigError(f'config.toml: {where}: id "{cid}" занят — выберите другое')
        if cid in ids:
            raise ConfigError(f'config.toml: id проверки "{cid}" встречается дважды')
        ids.add(cid)
        url = str(c.get('url', '')).strip()
        if not re.match(r'https?://', url):
            raise ConfigError(f'config.toml: {where}: url должен начинаться с http:// или https://')
        egress = str(c.get('egress', '')).strip().lower()
        if egress not in ('', 'other', 'node'):
            raise ConfigError(f'config.toml: {where}: egress — "other" (не с IP ноды), "node" (с IP ноды) '
                              'или не задан')
        asn = set()
        for a in c.get('egress_asn') or []:
            try:
                asn.add(int(str(a).upper().removeprefix('AS')))
            except ValueError:
                raise ConfigError(f'config.toml: {where}: egress_asn — номера сетей, например [13335]') from None
        out.append(RouteCheck(
            id=cid,
            title=str(c.get('title') or cid).strip(),
            url=url,
            egress=egress,
            egress_country=_str_set(c.get('egress_country'), where, 'egress_country', upper=True),
            egress_asn=asn,
            profiles=_str_set(c.get('profiles'), where, 'profiles', lower=True),
            hosts=_str_set(c.get('hosts'), where, 'hosts'),
            skip_tag=str(c.get('skip_tag', f'MONITORING_NO_{cid.upper()}')).strip(),
            alert=str(c.get('alert', '')).strip(),
        ))
    return out


def _sites(items):
    out, names = [], set()
    for i, s in enumerate(items):
        url = str(s.get('url', '')).strip()
        if not re.match(r'https?://', url):
            raise ConfigError(f'config.toml: [[site]] №{i + 1}: url должен начинаться с http:// или https://')
        name = str(s.get('name') or url.split('/')[2]).strip()
        if name in names:
            raise ConfigError(f'config.toml: [[site]] «{name}» встречается дважды')
        names.add(name)
        out.append(Site(name=name, url=url, keyword=str(s.get('keyword', '')),
                        any_status=bool(s.get('any_status', False))))
    return out


def _probes(items):
    out, names = [], set()
    for i, s in enumerate(items):
        name = str(s.get('name', '')).strip()
        url = str(s.get('url', '')).strip().rstrip('/')
        if not re.fullmatch(r'[a-z0-9_-]{1,30}', name):
            raise ConfigError(f'config.toml: [[probe]] №{i + 1}: name латиницей, например "ru-msk"')
        if name in names:
            raise ConfigError(f'config.toml: [[probe]] «{name}» встречается дважды')
        if not re.fullmatch(r'https?://[^/]+', url):
            raise ConfigError(f'config.toml: [[probe]] {name}: url вида "https://IP:9115"')
        ca = re.sub(r'\s+', '', str(s.get('ca', '')))
        if ca:
            try:
                der = base64.b64decode(ca, validate=True)
            except ValueError:
                der = b''
            if not der.startswith(b'\x30'):
                raise ConfigError(f'config.toml: [[probe]] {name}: ca — строка из вывода install.sh пробы '
                                  '(сертификат в base64)')
        names.add(name)
        out.append(Probe(name=name, url=url, user=str(s.get('user', '')), password=str(s.get('password', '')),
                         ca=ca))
    return out


def _rkn(r):
    if not r:
        return {}
    hours = r.get('interval_hours', 6)
    if not isinstance(hours, (int, float)) or not 1 <= hours <= 168:
        raise ConfigError('config.toml: [rkn] interval_hours — число часов от 1 до 168')
    lists = {}
    for key in ('extra', 'exclude'):
        v = r.get(key, [])
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            raise ConfigError(f'config.toml: [rkn] {key} — список доменов или IP'
                              + (' (или названий нод)' if key == 'exclude' else ''))
        lists[key] = [x.strip() for x in v]
    token = r.get('token', '')
    if not isinstance(token, str):
        raise ConfigError('config.toml: [rkn] token — строка (API-токен cheburcheck.ru)')
    minutes = r.get('probe_interval_minutes', 30)
    if not isinstance(minutes, (int, float)) or isinstance(minutes, bool) or not 5 <= minutes <= 720:
        raise ConfigError('config.toml: [rkn] probe_interval_minutes — число минут от 5 до 720')
    return {'rkn_enabled': bool(r.get('enabled', True)), 'rkn_interval': int(hours * 3600),
            'rkn_extra': lists['extra'], 'rkn_exclude': lists['exclude'],
            'rkn_token': token.strip(), 'rkn_probe_interval': int(minutes * 60)}


def _node_exporter(n):
    if not n:
        return 0
    port = n.get('port', 9100)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ConfigError('config.toml: [node_exporter] port — номер порта, например 9100')
    return port if n.get('enabled', True) else 0


def _bot(b):
    if not b:
        return None
    token = str(b.get('token', '')).strip()
    if not re.fullmatch(r'\d+:[\w-]{30,}', token):
        raise ConfigError('config.toml: [bot] token — токен бота от @BotFather вида 123456:ABC…')
    admins = b.get('admins', [])
    if not isinstance(admins, list) or not admins or not all(
            isinstance(a, int) or (isinstance(a, str) and a.strip().isdigit()) for a in admins):
        raise ConfigError('config.toml: [bot] admins — список Telegram ID, например [123456789]')
    tz = str(b.get('timezone', 'UTC')).strip() or 'UTC'
    try:
        ZoneInfo(tz)
    except Exception:
        raise ConfigError(f'config.toml: [bot] timezone = "{tz}" — нужен часовой пояс вида Europe/Moscow') from None
    return Bot(token, {int(a) for a in admins}, tz)


def load(path=CONFIG_PATH):
    try:
        with open(path, 'rb') as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f'Нет файла настроек {path}. Скопируйте config.example.toml в config.toml') from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f'config.toml: ошибка в файле — {e}') from None
    return parse(data)
