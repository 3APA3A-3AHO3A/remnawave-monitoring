"""Блокировки РФ: IP нод и домены сервиса по спискам блокировок через cheburcheck.ru.

cheburcheck.ru — открытый сервис (github.com/LowderPlay/cheburcheck): проверяет домен
или IP по реестру РКН, заблокированным подсетям и CDN (базы antifilter и др.).
Мы раз в несколько часов прогоняем через него IP всех нод и домены, на которые
ходят клиенты (адреса и SNI хостов, сайты из [[site]]), и подсвечиваем то, что
попало в списки. Уходят только IP и домены — без ключей и ссылок подписки.

Сканеры cheburcheck (проверка изнутри сетей операторов РФ) требуют API-токена —
он выдаётся по заявке; без токена — только списки.
"""
import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from . import exporter, links
from .util import esc, log, node_ip, now, read_json, write_json

API = 'https://cheburcheck.ru/api/v1'
PAUSE = 4                   # между запросами: заявлено 30 в минуту, на деле 429 бывает и при 24
RETRY_429 = (20, 40)        # ответ 429 — подождать и повторить
TIMEOUT = 20


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _public(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved)


def host_of(address):
    """'host:port', 'https://host/path', '[v6]:port' → host."""
    a = str(address or '').strip()
    if '://' in a:
        a = urllib.parse.urlsplit(a).hostname or ''
    elif a.startswith('['):
        a = a[1:].split(']', 1)[0]
    elif a.count(':') == 1:
        a = a.rsplit(':', 1)[0]
    return a.strip().lower().rstrip('.')


def targets(cfg, clients, state=None):
    """Что проверять: [{'target', 'kind': 'node'|'domain', 'name'}] без повторов.
    Ноды — по IP из панелей (частные адреса пропускаем) и по IP из адресов хостов, если клиенты
    ходят на другой адрес ноды; домены — адреса и SNI хостов для проверок, сайты из [[site]]
    и [rkn] extra; без того, что в [rkn] exclude. sni_only=True — домен стоит только в SNI."""
    state = {} if state is None else state
    out, seen = [], set()

    def add(target, kind, name):
        if target and target not in seen:
            seen.add(target)
            out.append({'target': target, 'kind': kind, 'name': name})
        elif target in seen:
            for t in out:
                if t['target'] == target and name not in t['name'].split(' / '):
                    t['name'] += f' / {name}'

    by_ip, off = {}, set()          # (панель, IP ноды) → название; выключенные и из exclude_nodes
    answered = set()
    for p in cfg.panels:
        try:
            nodes = clients[p.id].nodes() or []
        except Exception as e:
            log('rkn', f'[{p.title}] ноды не получены: {e}')
            continue
        answered.add(p.id)
        for n in nodes:
            if not isinstance(n, dict):
                continue
            ip = node_ip(p, dict(n, address=host_of(n.get('address'))), state)
            if not exporter.node_is_watched(n, p):
                off.add((p.id, ip))
                continue
            by_ip[(p.id, ip)] = n.get('name') or ip
            if ip and _public(ip):
                add(ip, 'node', n.get('name') or ip)
    known = set(seen)
    for c in links.CLIENT_IPS:
        ip, node = c['ip'], (c['panel'], c['node_ip'])
        if ip in known or not _public(ip) or c['panel'] not in answered:
            continue
        if (c['panel'], ip) in off or (node in off and node not in by_ip):
            continue
        add(ip, 'node', by_ip.get(node) or c['host'])
    domains = list(links.DOMAINS) + [host_of(s.url) for s in cfg.sites] + list(cfg.rkn_extra)
    for d in domains:
        d = host_of(d)
        if not d:
            continue
        if _is_ip(d):
            if _public(d):
                add(d, 'node', d)
        else:
            add(d, 'domain', d)
    # Сайт из [[site]] и домен из extra проверяем как адрес, даже если он же стоит в SNI
    direct = {host_of(s.url) for s in cfg.sites} | {host_of(x) for x in cfg.rkn_extra}
    for t in out:
        if t['kind'] == 'domain' and t['target'] in links.SNI_ONLY - direct:
            t['sni_only'] = True
    return [t for t in out if not excluded(cfg, t['target'], t['name'])]


def excluded(cfg, target, name):
    """Адрес или его подпись стоит в [rkn] exclude."""
    skip = {x.lower() for x in cfg.rkn_exclude}
    return target.lower() in skip or bool({n.lower() for n in name.split(' / ')} & skip)


def allowed(cfg, ip, name):
    """Можно ли отдать IP сканерам: публичный и не исключён."""
    return _public(ip) and not excluded(cfg, ip, name)


def _get(path):
    req = urllib.request.Request(API + path, headers={'Accept': 'application/json',
                                                      'User-Agent': 'remnawave-monitoring'})
    for wait in RETRY_429 + (None,):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            if e.code != 429 or wait is None:
                raise
            time.sleep(wait)


def reasons(res):
    """Ответ /check → (причины блокировки, заблокированные CDN)."""
    res = res or {}
    out = []
    if res.get('rkn_domain'):
        out.append('домен в реестре РКН')
    subnets = [str(s) for s in (res.get('blocked_subnets') or []) if s]
    if subnets:
        out.append('подсеть в списках: ' + ', '.join(subnets[:3]) + (' …' if len(subnets) > 3 else ''))
    cdn = [str(k) for k, v in (res.get('cdn_providers') or {}).items() if v] if res.get('blocked') else []
    if res.get('blocked') and not out and not cdn:
        out.append('в списках блокировок')
    return out, cdn


def verdict(kind, res):
    """(блокировка?, причина, CDN). IP ноды в сети заблокированного CDN — блокировка: клиенты
    ходят на этот IP. Домен за таким CDN — нет: для Reality домен только в SNI, а клиент
    подключается к IP ноды; такой домен лишь отмечаем в сводке."""
    why, cdn = reasons(res)
    if kind == 'node' and cdn:
        why.append('IP в сети заблокированного CDN: ' + ', '.join(cdn))
    return bool(why), '; '.join(why), ', '.join(cdn)


def run(cfg, clients, check=None):
    """Проверить все цели и сохранить rkn/last.json. check — для тестов."""
    check = check or (lambda t: _get('/check?target=' + urllib.parse.quote(t, safe='')))
    items, errors = [], 0
    before = {x.get('target'): x for x in (load_last(cfg) or {}).get('items') or [] if x.get('blocked')}
    for i, t in enumerate(targets(cfg, clients)):
        if i:
            time.sleep(PAUSE)
        try:
            res = check(t['target'])
        except Exception as e:
            errors += 1
            log('rkn', f'{t["target"]}: {e}')
            # не ответил про один адрес — это не «пропал из списков»: прошлая блокировка остаётся
            old = before.get(t['target'])
            items.append(dict(t, ok=False, **({k: old.get(k, '') for k in ('blocked', 'why', 'cdn')} if old else {})))
            continue
        blocked, why, cdn = verdict(t['kind'], res)
        items.append(dict(t, ok=True, blocked=blocked, why=why, cdn=cdn))
    if items and errors == len(items):
        raise RuntimeError('cheburcheck.ru не ответил ни на одну цель')
    data = {'time': now().strftime('%Y-%m-%d %H:%M'), 'ts': time.time(), 'items': items}
    write_json(path(cfg), data)
    blocked = [x for x in items if x.get('blocked')]
    log('rkn', f'проверено {len(items) - errors} из {len(items)}, в списках: '
               + (', '.join(x['target'] for x in blocked) or 'ничего'))
    return data


def path(cfg):
    return os.path.join(cfg.data_dir, 'rkn', 'last.json')


def load_last(cfg):
    return read_json(path(cfg), None)


def telegram_section(data):
    """Блок для ежедневной сводки."""
    if not data:
        return []
    items = data.get('items') or []
    blocked = [x for x in items if x.get('blocked')]
    failed = [x for x in items if not x.get('ok')]
    lines = ['', '<b>🚫 Блокировки РФ</b> (cheburcheck, ' + esc(data.get('time', '')) + ' UTC)']
    for x in blocked:
        kind = 'нода' if x['kind'] == 'node' else 'домен'
        lines.append(f'• {kind} {esc(x["name"])} <code>{esc(x["target"])}</code> — {esc(x.get("why", ""))}')
    if not blocked:
        lines.append(f'• ни один из {len(items) - len(failed)} адресов не в списках')
    behind = [x for x in items if x.get('ok') and not x.get('blocked') and x.get('cdn')]
    if behind:
        lines.append(f'<i>за заблокированным CDN ({esc(", ".join(sorted({x["cdn"] for x in behind})))}), '
                     f'на Reality не влияет: {esc(", ".join(x["target"] for x in behind))}</i>')
    if failed:
        lines.append(f'<i>не проверены: {len(failed)}</i>')
    return lines
