"""Факты для «Подробнее» в боте: что именно видно, без советов.

Блокировка РФ (сканеры) — у каких провайдеров блок, на каком слое и с какого времени
(из rkn/scan.json, его пишет scan.py), плюс есть ли адрес в списках РКН.
Сайт не открывается из РФ — на каком этапе обрывается запрос с каждой пробы: blackbox на
пробе по запросу ?debug=true отдаёт журнал проверки с отметками времени TCP/TLS/ответа.
"""
import base64
import http.client
import re
import socket
import ssl
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from . import rkn, scan
from .util import esc

PROBE_TLS_NAME = 'rwmon-probe'   # как в render.PROBE_TLS_NAME
DEBUG_TIMEOUT = 20           # blackbox ждёт сайт до 15 с, плюс дорога до пробы
ZERO = '0001-01-01'          # так blackbox пишет «события не было»


def _tg_time(ts):
    from .alertfmt import tg_time
    return tg_time(ts, 'wDT' if time.time() - ts > 86400 else 't')


# ── сканеры cheburcheck ──

def rkn_scan_rows(cfg, target):
    data = scan.load(cfg)
    x = (data.get('items') or {}).get(target)
    if not x:
        return [('Сканеры', 'измерения нет')]
    rows = [('Видят блок', f'{x.get("bad", 0)} из {x.get("answered", 0)}'
             + (f', без вердикта {x["uncertain"]}' if x.get('uncertain') else '')),
            ('Открывают', str(x.get('ok', 0)))]
    since = x.get('since') or {}
    scanners = x.get('scanners')
    if scanners is None:          # измерение до 3.8.0: только кто и какой вердикт
        for v in scan.bad_kinds(x.get('sni_only')):
            title = scan.BAD[v]
            for who in (x.get('by') or {}).get(v) or []:
                rows.append((who, esc(title)))
    for s in scanners or []:
        facts = s.get('facts') or [scan.BAD.get(v, v) for v in s.get('verdicts') or []]
        val = '<br>'.join(esc(f) for f in facts)
        if s.get('who') in since:
            val += f'<br>с {_tg_time(since[s["who"]])}'
        rows.append((s['who'] + (f' · {s["asn"]}' if s.get('asn') else ''), val))
    if x.get('ts'):
        rows.append(('Измерено', _tg_time(x['ts'])))
    rows.append(('Списки РКН', esc(rkn_lists(cfg, target))))
    return rows


def rkn_lists(cfg, target):
    last = rkn.load_last(cfg) or {}
    for it in last.get('items') or []:
        if it.get('target') == target:
            if not it.get('ok'):
                return 'не проверен'
            return (it.get('why') or 'в списках') if it.get('blocked') else f'нет (проверка {last.get("time", "")} UTC)'
    return 'не проверялся'


# ── сайт из РФ: журнал blackbox ──

def _kv(line):
    return dict(re.findall(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)', line))


def _set(v):
    return bool(v) and not v.startswith(ZERO)


def _err_kind(err):
    e = err.lower()
    if 'reset' in e:
        return 'сброс (RST)'
    if 'refused' in e:
        return 'отказ (RST на SYN)'
    if 'timeout' in e or 'deadline' in e:
        return 'таймаут'
    if 'eof' in e:
        return 'соединение закрыто'
    return err.strip('"').split(': ', 1)[-1][:80]


def parse_debug(text):
    """Журнал blackbox (?debug=true) → строка «где оборвалось». Только факты из журнала."""
    lines = text.splitlines()
    get = lambda msg: [_kv(ln) for ln in lines if f'msg="{msg}"' in ln]   # noqa: E731
    ip = [x.get('ip') for x in get('Resolved target address') if x.get('ip')]
    if get('Error resolving address') or get('Resolution with IP protocol failed'):
        err = (get('Error resolving address') or get('Resolution with IP protocol failed'))[-1].get('err', '')
        return 'DNS — не резолвится: ' + _err_kind(err)
    dur = next((x.get('duration_seconds') for x in get('Probe failed') + get('Probe succeeded')), '')
    took = f' за {float(dur):.1f} с' if dur else ''
    status = [x.get('status_code') for x in get('Received HTTP response')]
    err = next((x.get('err', '') for x in get('Error for HTTP request')), '')
    t = (get('Response timings for roundtrip') or [{}])[-1]
    parts = [f'DNS → {ip[-1]}' if ip else 'DNS ок']
    https = _set(t.get('tlsStart'))
    if not _set(t.get('gotConn')) and not https:
        parts.append('TCP — не соединилось: ' + _err_kind(err) + took)
        return '; '.join(parts)
    parts.append('TCP ок')
    if https:
        if not _set(t.get('gotConn')):
            parts.append('TLS — ClientHello отправлен, ServerHello нет: ' + _err_kind(err) + took)
            return '; '.join(parts)
        parts.append('TLS ок')
    if not _set(t.get('responseStart')):
        parts.append('HTTP — запрос отправлен, ответа нет: ' + _err_kind(err or 'timeout') + took)
        return '; '.join(parts)
    if status:
        parts.append(f'HTTP {status[-1]}')
    failed = [x for x in lines if 'level=ERROR' in x and 'Probe failed' not in x]
    if failed and not err:
        parts.append(_kv(failed[0]).get('msg', '').strip('"'))
    elif err:
        parts.append(_err_kind(err))
    return '; '.join(parts)


class _ProbeConnection(http.client.HTTPSConnection):
    """HTTPS к пробе по IP со сверкой её сертификата: имя в нём — rwmon-probe (см. probe/install.sh)."""

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=PROBE_TLS_NAME)


def _fetch_debug(probe, site):
    module = 'http_any' if site.any_status else 'http_2xx'
    u = urllib.parse.urlsplit(probe.url)
    path = '/probe?' + urllib.parse.urlencode({'module': module, 'target': site.url, 'debug': 'true'})
    ctx = ssl.create_default_context(cadata=base64.b64decode(probe.ca))
    conn = _ProbeConnection(u.hostname, u.port or 443, timeout=DEBUG_TIMEOUT, context=ctx)
    headers = {'User-Agent': 'remnawave-monitoring'}
    if probe.user:
        headers['Authorization'] = 'Basic ' + base64.b64encode(f'{probe.user}:{probe.password}'.encode()).decode()
    try:
        conn.request('GET', path, headers=headers)
        r = conn.getresponse()
        if r.status != 200:
            raise RuntimeError(f'HTTP {r.status}')
        return r.read().decode('utf-8', 'replace')
    finally:
        conn.close()


def site_ru_rows(cfg, site_name, fetch=None):
    site = next((s for s in cfg.sites if s.name == site_name), None)
    if not site:
        return []
    host = rkn.host_of(site.url)
    rows = [('Адрес', esc(host))]           # без пути: в нём может быть секретная ссылка подписки
    probes = [p for p in cfg.probes if fetch or getattr(p, 'ca', '')]   # без сертификата пробы пароль не шлём

    def one(p):
        try:
            return p.name, parse_debug((fetch or _fetch_debug)(p, site))
        except Exception as e:
            return p.name, f'проба не ответила: {type(e).__name__} {e}'[:120]
    if probes:
        with ThreadPoolExecutor(len(probes)) as ex:
            for name, fact in ex.map(one, probes):
                rows.append((f'Проба {name}', esc(fact)))
    x = (scan.load(cfg).get('items') or {}).get(host)
    if x:
        val = f'блок видят {x.get("bad", 0)} из {x.get("answered", 0)}'
        if x.get('bad'):
            val += ' — ' + scan.why(x)
        rows.append(('Сканеры РФ', esc(val) + (f', измерено {_tg_time(x["ts"])}' if x.get('ts') else '')))
    lists = rkn_lists(cfg, host)
    if lists != 'не проверялся':
        rows.append(('Списки РКН', esc(lists)))
    return rows


def rows(cfg, uid, labels):
    """Строки фактов для правила; [] — у правила своих фактов нет."""
    try:
        if uid == 'rwmon-rkn-scan' and labels.get('target'):
            return rkn_scan_rows(cfg, labels['target'])
        if uid == 'rwmon-site-down-ru' and labels.get('site'):
            return site_ru_rows(cfg, labels['site'])
    except Exception as e:
        return [('Факты', esc(f'не собрались: {e}'))]
    return []
