"""Сканеры cheburcheck в сетях операторов РФ: как адрес открывается у реальных провайдеров.

Списки блокировок (rkn.py) говорят, попал ли адрес в реестр. Сканеры — открывается ли он
на деле: каждый стоит в сети одного провайдера (МТС, Ростелеком, Уфанет…) и отдаёт вердикт —
ok, tspu_block (режет ТСПУ), sni_block (режут по имени сайта), dns_spoofing, cdn_block.

cdn_block («CDN Блок 16–20») — не блокировка адреса: сам адрес у провайдера открывается,
а режутся (после первых 16–20 КБ) соединения с зарубежными CDN. Это свойство сети
провайдера — его показываем справкой («CDN 16–20 КБ у N»), тревогой не считаем.

Проверка сканерами нужна API-токен ([rkn] token), кредитов она не тратит, но частота
запросов ограничена. Поэтому адреса идут по одному, по кругу, раз в probe_interval_minutes:
каждый раз берём тот, что проверяли давнее всех. Ответ 429 (слишком часто) — пауза
удваивается (до 6 часов), пока сервис снова не ответит. Адресов немного, и круг за сутки
обычно замыкается; сохранённое измерение у cheburcheck живёт 3 часа, так что чаще и не нужно.

Блокировкой считаем, когда её видят хотя бы MIN_BAD сканеров: одиночный вердикт бывает
ложным (сканер в сети с кривым DNS или упавшим маршрутом).

Домен, который стоит у хостов только в SNI (sni_only), — особый случай: клиент подключается к IP
ноды, а не к серверу домена. tspu_block у него значит «не открывается IP сайта» (например, IP
Cloudflare) и клиентов не касается — это справка. Тревога — только по SNI и подмене DNS.
"""
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import rkn
from .util import esc, log, now, read_json, write_json

BAD = {'tspu_block': 'ТСПУ', 'sni_block': 'по SNI', 'dns_spoofing': 'подмена DNS'}
NOTE = {'cdn_block': 'CDN 16–20 КБ'}   # справка, не блокировка (см. выше)
MIN_BAD = 2                 # столько сканеров должны видеть блокировку
STREAM_TIMEOUT = 150        # сколько ждём событие done, секунд
BACKOFF_MAX = 6 * 3600
KEEP = 3 * 86400            # результаты старше не показываем: адрес, видимо, убрали из проверок
RETRY = 1800                # срочный адрес, который не удалось проверить, — снова через столько
CACHE = 3 * 3600            # столько cheburcheck хранит измерение: внеочередная проверка раньше
                            # вернула бы тот же сохранённый ответ
URGENT = {}                 # {IP: имя хоста} — не открываются из РФ; ставит exporter
WAKE = threading.Event()    # будит поток, когда появился новый срочный адрес
_lock = threading.Lock()


class RateLimited(Exception):
    pass


def path(cfg):
    return os.path.join(cfg.data_dir, 'rkn', 'scan.json')


def load(cfg):
    data = read_json(path(cfg), {}) or {}
    for x in (data.get('items') or {}).values():
        normalize(x)
    return data


def bad_kinds(sni_only):
    """Какие вердикты — блокировка: у домена только из SNI обрыв TCP до его IP не считается."""
    return [v for v in BAD if not (sni_only and v == 'tspu_block')]


def normalize(x):
    """Итог по сохранённому разбору «у кого какой вердикт»: блокировка — только виды из BAD.
    Нужен для измерений, сохранённых, когда cdn_block ещё считался блокировкой."""
    by = x.get('by') or {}
    who = set()
    for v in bad_kinds(x.get('sni_only')):
        who.update(by.get(v) or [])
    cdn = set(by.get('cdn_block') or [])
    if x.get('v') != 2:              # раньше «только cdn_block» не шёл в «открывают»
        x['ok'] = x.get('ok', 0) + len(cdn - who)
        x['v'] = 2
    x['bad'] = len(who)
    x['blocked'] = x['bad'] >= MIN_BAD
    x['cdn'] = len(cdn)
    return x


def _req(url, token=None, accept='application/json'):
    h = {'Accept': accept, 'User-Agent': 'remnawave-monitoring'}
    if token:
        h['Authorization'] = f'Bearer {token}'
    return urllib.request.Request(url, headers=h)


def events(lines, deadline=None):
    """Строки text/event-stream → (событие, данные) по одному. deadline — time.time(), после
    которого бросаем чтение: сервер шлёт «пинги», и без срока поток мог бы не кончиться."""
    ev, data = None, []
    for raw in lines:
        if deadline and time.time() > deadline:
            return
        line = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else raw
        line = line.rstrip('\r\n')
        if not line:
            if ev or data:
                try:
                    yield ev or 'message', json.loads('\n'.join(data)) if data else {}
                except ValueError:
                    pass
            ev, data = None, []
        elif line.startswith(':'):
            continue                           # комментарий-«пинг» сервера
        elif line.startswith('event:'):
            ev = line[6:].strip()
        elif line.startswith('data:'):
            data.append(line[5:].lstrip())
    if ev or data:
        try:
            yield ev or 'message', json.loads('\n'.join(data)) if data else {}
        except ValueError:
            pass


def probe(target, token, check=None, stream=None):
    """Один адрес через все доступные сканеры → {'online', 'results': [...]}.
    check/stream — для тестов."""
    try:
        res = check(target) if check else rkn._get('/check?target=' + urllib.parse.quote(target, safe=''))
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RateLimited() from e
        raise
    cid = (res or {}).get('id')
    if not cid:
        raise RuntimeError('cheburcheck не дал id проверки')
    url = f'{rkn.API}/probe/{urllib.parse.quote(cid, safe="")}'
    out = {'online': 0, 'results': []}
    try:
        lines = stream(url) if stream else urllib.request.urlopen(
            _req(url, token, 'text/event-stream'), timeout=STREAM_TIMEOUT)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise RateLimited() from e
        raise
    try:
        for ev, d in events(lines, time.time() + STREAM_TIMEOUT):
            if ev == 'started':
                out['online'] = int(d.get('online_probes') or 0)
            elif ev == 'result':
                out['results'].append({
                    'provider': str(d.get('provider') or f'сканер {d.get("probe_id", "?")}'),
                    'region': str(d.get('region') or ''),
                    'asn': str(d.get('asn') or ''),
                    'verdicts': [str(v) for v in (d.get('verdicts') or [])],
                    'facts': facts(d)})
            elif ev == 'done':
                break
    finally:
        close = getattr(lines, 'close', None)
        if close:
            close()
    return out


def _evidence(h):
    e = h.get('probe_evidence')
    return (e or {}).get('type', '') if isinstance(e, dict) else str(e or '')


def _dns_answer(o):
    out = o.get('outcome') or {}
    t = out.get('type') if isinstance(out, dict) else ''
    if t == 'Answer':
        return ', '.join(str(a) for a in (out.get('addresses') or [])[:3]) or 'пусто'
    if t == 'NoRecords':
        return 'нет записей'
    if t == 'Error':
        return 'ошибка: ' + str(out.get('message') or '')[:60]
    return '?'


def facts(d):
    """Что именно увидел сканер, по слоям — из полей ответа cheburcheck (см. github.com/LowderPlay/
    cheburcheck, website/src/api/probe.rs): ТСПУ — TCP-трассировка до адреса на порт 443 оборвалась
    без ответа, а на пути найден узел DPI (dpi_hop); по SNI — TLS с нашим именем в SNI к контрольным
    серверам гаснет на ClientHello; DNS — резолверы в сети провайдера отдают подменённый ответ."""
    v = set(d.get('verdicts') or [])
    out = []
    if 'tspu_block' in v:
        hop = d.get('dpi_hop')
        out.append('TCP :443 — на SYN нет ответа (таймаут)' + (f', узел DPI на {hop}-м хопе' if hop else ''))
    if 'sni_block' in v:
        hr = [h for h in (d.get('host_results') or []) if isinstance(h, dict)]
        wl = [h for h in hr if h.get('host') == 'Whitelist'] or hr
        hello = sum(1 for h in wl if _evidence(h) == 'ClientHello')
        tcp = sum(1 for h in wl if _evidence(h) == 'ConnectionError')
        out.append(f'TLS — ClientHello с этим SNI без ответа или сброшен: {hello} из {len(wl)} контрольных серверов'
                   + (f' (до {tcp} не открылся TCP)' if tcp else ''))
    if 'dns_spoofing' in v:
        dns = d.get('dns') or {}
        obs = [o for o in (dns.get('observations') or []) if isinstance(o, dict)]
        sus = [o for o in obs if o.get('suspected_spoofing')]
        ex = '; '.join(f'{o.get("provider", "?")}/{o.get("protocol", "?")} → {_dns_answer(o)}' for o in sus[:2])
        out.append(f'DNS — подменённый ответ у {len(sus)} из {len(obs)} запросов' + (f': {ex}' if ex else ''))
    if 'cdn_block' in v:
        cut = [h.get('probe_evidence', {}).get('bytes') for h in (d.get('host_results') or [])
               if isinstance(h, dict) and _evidence(h) == 'DataTimeout']
        cut = [c for c in cut if isinstance(c, (int, float))]
        if cut:
            out.append(f'CDN — передача обрывается после ~{max(cut) // 1024} КБ')
    if d.get('cached'):
        out.append('(сохранённое измерение cheburcheck)')
    return out


def summarize(raw, sni_only=False):
    """Ответы сканеров → итог: сколько ok, у кого какая блокировка."""
    res = raw.get('results') or []
    bad = bad_kinds(sni_only)
    by = {}
    ok = uncertain = 0
    for r in res:
        marks = [v for v in r['verdicts'] if v in BAD or v in NOTE]
        who = r['provider'] + (f' ({r["region"]})' if r['region'] else '')
        for v in marks:
            by.setdefault(v, []).append(who)
        if not any(v in BAD for v in r['verdicts']):
            # cdn_block: сам адрес открывается (режутся зарубежные CDN) — считаем «открывает»
            if any(v in ('ok', 'whitelist', 'cdn_block') for v in r['verdicts']):
                ok += 1
            else:
                uncertain += 1
    bad_n = sum(1 for r in res if any(v in bad for v in r['verdicts']))
    cdn_n = sum(1 for r in res if 'cdn_block' in r['verdicts'])
    # у кого блок и что именно видно — для «Подробнее» в боте
    scanners = sorted(({'who': r['provider'] + (f' ({r["region"]})' if r['region'] else ''),
                        'asn': r.get('asn', ''),
                        'verdicts': [v for v in r['verdicts'] if v in BAD],
                        'facts': [f for f in r.get('facts') or [] if not f.startswith('CDN')]}
                       for r in res if any(v in bad for v in r['verdicts'])), key=lambda x: x['who'])
    return {'answered': len(res), 'online': raw.get('online', 0), 'ok': ok, 'uncertain': uncertain,
            'bad': bad_n, 'cdn': cdn_n, 'by': {k: sorted(set(v)) for k, v in by.items()},
            'scanners': scanners, 'blocked': bad_n >= MIN_BAD, 'sni_only': bool(sni_only), 'v': 2}


def since(prev, s, ts):
    """С какого времени каждый провайдер видит блок: из прошлого измерения, если видел и тогда."""
    old = (prev or {}).get('since') or {}
    return {x['who']: old.get(x['who'], ts) for x in s.get('scanners') or []}


def why(item):
    """«ТСПУ: МТС (Москва), Билайн; по SNI: …» — для алерта и сводки."""
    parts = []
    for v in bad_kinds(item.get('sni_only')):
        who = (item.get('by') or {}).get(v)
        if who:
            parts.append(f'{BAD[v]}: ' + ', '.join(who[:4]) + (f' и ещё {len(who) - 4}' if len(who) > 4 else ''))
    return '; '.join(parts)


def site_ip(item):
    """У каких сканеров не открывается IP сайта домена, который нужен только в SNI."""
    return ((item.get('by') or {}).get('tspu_block') or []) if item.get('sni_only') else []


def note(item):
    """«CDN 16–20 КБ у 8: …», «IP сайта не открывается у 2: …» — справка к таблице, не блокировка."""
    parts = []
    for title, who in (
            ('IP сайта не открывается у {} (домен только в SNI, клиенты на этот IP не ходят)', site_ip(item)),
            (NOTE['cdn_block'] + ' у {} (не блокировка: у провайдера режутся зарубежные CDN)',
             (item.get('by') or {}).get('cdn_block') or [])):
        if who:
            parts.append(title.format(len(who)) + ': ' + ', '.join(who[:4])
                         + (f' и ещё {len(who) - 4}' if len(who) > 4 else ''))
    return '; '.join(parts)


def kinds(item):
    """Только виды блокировки («ТСПУ, по SNI») — для метки алерта: список провайдеров меняется
    от проверки к проверке, и в метке он плодил бы ложные «восстановилось/снова упало»."""
    return ', '.join(BAD[v] for v in bad_kinds(item.get('sni_only')) if (item.get('by') or {}).get(v))


def set_urgent(urgent):
    """Хосты, что не открываются из РФ: их IP — сканерам вне очереди. Будим поток, только если
    появился адрес, которого в срочных ещё не было."""
    global URGENT
    with _lock:
        new = set(urgent) - set(URGENT)
        URGENT = dict(urgent)
    if new:
        WAKE.set()


def urgent_pick(items, tried=None):
    """Срочный адрес, если есть: не проверявшийся сканерами дольше CACHE. tried — {адрес: время}
    неудачных попыток: после такой берём другой адрес, а к этому вернёмся через RETRY."""
    tried = tried or {}
    with _lock:
        cand = [(ip, name) for ip, name in URGENT.items()
                if time.time() - items.get(ip, {}).get('ts', 0) > CACHE
                and time.time() - tried.get(ip, 0) > RETRY]
    if not cand:
        return None
    ip, name = min(cand, key=lambda x: items.get(x[0], {}).get('ts', 0))
    return {'target': ip, 'kind': 'node', 'name': name, 'urgent': True}


def pick(tgts, items, tried=None):
    """Следующий адрес: тот, что не проверяли дольше всех (новые — первыми). Неудачная попытка
    тоже считается, иначе адрес с ошибкой выбирался бы снова и снова."""
    tried = tried or {}
    if not tgts:
        return None
    return min(tgts, key=lambda t: (max(items.get(t['target'], {}).get('ts', 0), tried.get(t['target'], 0)), t['target']))


def step(cfg, clients, data, probe_fn=None):
    """Один шаг: проверить очередной адрес. Возвращает паузу до следующего шага, секунд."""
    interval = cfg.rkn_probe_interval
    items = data.setdefault('items', {})
    tgts = rkn.targets(cfg, clients)
    current = {t['target'] for t in tgts}
    with _lock:
        hot = set(URGENT)
    # Пропавший из проверок домен (убрали [[site]] или хост) — сразу: иначе его старый блок
    # горел бы в алертах ещё сутки. Ноду — через сутки: список нод бывает пуст, пока панель недоступна.
    for k in [k for k, v in items.items() if time.time() - v.get('ts', 0) > KEEP
              or (k not in current and k not in hot
                  and (v.get('kind') == 'domain' or time.time() - v.get('ts', 0) > 86400))]:
        items.pop(k)
    names = {t['target']: t for t in tgts}
    for k, x in items.items():                     # домен стал (перестал быть) только в SNI — итог сразу
        if k in names and bool(x.get('sni_only')) != bool(names[k].get('sni_only')):
            x['sni_only'] = bool(names[k].get('sni_only'))
            normalize(x)
    tried = data['tried'] = {k: v for k, v in (data.get('tried') or {}).items() if k in current or k in hot}
    t = urgent_pick(items, tried)
    if t and t['target'] in names:                 # адрес и так в списке — его подпись и вид
        t = dict(names[t['target']], urgent=True)
    t = t or pick(tgts, items, tried)
    if not t:
        return interval
    try:
        raw = (probe_fn or (lambda x: probe(x, cfg.rkn_token)))(t['target'])
    except RateLimited:
        data['backoff'] = min(max(data.get('backoff', 0) * 2, interval), BACKOFF_MAX)
        log('scan', f'cheburcheck просит реже (429) — следующая проверка через {data["backoff"] // 60} мин')
        return data['backoff']
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            log('scan', f'токен не принят ({e.code}) — проверьте [rkn] token; повторю через 6 ч')
            return BACKOFF_MAX
        tried[t['target']] = time.time()
        raise
    except Exception:
        tried[t['target']] = time.time()
        raise
    data['backoff'] = 0
    s = summarize(raw, t.get('sni_only'))
    if not s['answered']:
        log('scan', f'{t["target"]}: ни один сканер не ответил')
        tried[t['target']] = time.time()
        return interval
    ts = time.time()
    tried.pop(t['target'], None)
    items[t['target']] = dict(s, name=t['name'], kind=t['kind'], ts=ts, since=since(items.get(t['target']), s, ts),
                              time=now().strftime('%Y-%m-%d %H:%M'))
    log('scan', ('вне очереди (не открывается из РФ) ' if t.get('urgent') else '')
                + f'{t["target"]}: ответили {s["answered"]} из {s["online"]}, ok {s["ok"]}'
                + (f', блокировка: {why(s)}' if s['bad'] else '')
                + (f', {note(s)}' if note(s) else ''))
    return interval


def loop(cfg, clients, stop=None):
    """Поток: шаги по кругу. Первый — через минуту, когда reporter уже собрал хосты."""
    time.sleep(60)
    data = load(cfg)
    while not (stop and stop.is_set()):
        try:
            wait = step(cfg, clients, data)
            write_json(path(cfg), data)
        except Exception as e:
            log('scan', f'ошибка: {e} — повторю через {cfg.rkn_probe_interval // 60} мин')
            wait = cfg.rkn_probe_interval
        sleep(wait, data, stop)


def sleep(wait, data, stop=None):
    """Ждать до следующего шага; срочный адрес прерывает ожидание — но не паузу после 429."""
    end = time.time() + wait
    while time.time() < end and not (stop and stop.is_set()):
        if WAKE.wait(max(0.0, end - time.time())):
            WAKE.clear()
            if not data.get('backoff') and urgent_pick(data.get('items') or {}, data.get('tried')):
                return


def start(cfg, clients):
    if cfg.rkn_enabled and cfg.rkn_token:
        threading.Thread(target=loop, args=(cfg, clients), daemon=True, name='scan').start()
        log('scan', f'сканеры cheburcheck: адрес раз в {cfg.rkn_probe_interval // 60} мин')


def lines(data, out):
    """Метрики: по строке на адрес — сколько сканеров видят блокировку и итог."""
    for target, x in (data.get('items') or {}).items():
        name = x['name'] if x['name'] == target else f'{x["name"]} · {target}'
        labels = {'target': target, 'kind': x.get('kind', ''), 'name': name,
                  'why': kinds(x) if x.get('blocked') else ''}
        out.add('rwmon_rkn_scan_blocked', labels, 1 if x.get('blocked') else 0)
        out.add('rwmon_rkn_scan_info', {'target': target, 'name': name,
                                        'who': '; '.join(p for p in (why(x), note(x)) if p)}, 1)
        out.add('rwmon_rkn_scan_bad', {'target': target, 'name': name}, x.get('bad', 0))
        out.add('rwmon_rkn_scan_ok', {'target': target, 'name': name}, x.get('ok', 0))
        out.add('rwmon_rkn_scan_answered', {'target': target, 'name': name}, x.get('answered', 0))
        out.add('rwmon_rkn_scan_timestamp_seconds', {'target': target, 'name': name}, x.get('ts', 0))


def telegram_section(data):
    """Блок для ежедневной сводки."""
    items = (data or {}).get('items') or {}
    if not items:
        return []
    day = [x for x in items.values() if time.time() - x.get('ts', 0) <= 86400]
    blocked = sorted(((k, x) for k, x in items.items() if x.get('blocked')), key=lambda kx: (kx[1]['name'], kx[0]))
    lines = ['', '<b>📡 Сканеры в сетях РФ</b> (cheburcheck)']
    for target, x in blocked:
        kind = 'нода' if x.get('kind') == 'node' else 'домен'
        ip = f' <code>{esc(target)}</code>' if x['name'] != target else ''   # у ноды бывает несколько IP
        lines.append(f'• {kind} {esc(x["name"])}{ip}: блокируют {x["bad"]} из {x["answered"]} — {esc(why(x))}')
    if not blocked:
        lines.append(f'• блокировок не видят, адресов: {len(items)}'
                     + (f' (за сутки проверено {len(day)})' if len(day) != len(items) else ''))
    elif len(day) != len(items):
        lines.append(f'<i>за сутки проверено {len(day)} из {len(items)} адресов</i>')
    closed = sorted(k for k, x in items.items() if len(site_ip(x)) >= MIN_BAD)
    if closed:
        lines.append(f'<i>не открывается IP сайта, на клиентов не влияет (домен только в SNI): {esc(", ".join(closed))}</i>')
    return lines
