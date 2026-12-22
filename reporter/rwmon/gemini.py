"""Gemini через каждый хост: отвечает ли он клиентам.

Страница gemini.google.com открывается и с адреса, которому Gemini отказывает,
поэтому «сайт открылся» ничего не говорит. Проверка без аккаунта открывает страницу,
берёт из неё поля сеанса и отправляет одно короткое сообщение — как сторож Gemini
в vps-psiphon. Ответ:
  - есть реплика с местом выхода — работает;
  - ошибка 1060 — Google отказывает этому IP;
  - страница уходит на google.com/sorry — капча;
  - таймаут, обрыв, ошибка HTTP — нет ответа;
  - остальное (капча только на анонимное сообщение, незнакомый формат) — непонятно:
    для клиентов с аккаунтом это не доказывает сбоя, алерта нет.

Запрос идёт через SOCKS-порт, который xray-checker держит для хоста (проверка «На ноду»),
то есть проходит роутинг ноды, как у клиента. Какой порт у какого хоста, говорит API
xray-checker. Хосты, которые не работают целиком, пропускаются: о них есть свой алерт.
"""
import http.client
import json
import os
import random
import re
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor

from .util import log, read_json, write_json

HOST = 'gemini.google.com'
PAGE = '/app'
SEND = '/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate'
CHECKER_API = 'http://127.0.0.1:2112/api/v1/proxies'     # порт — render.checkers, проверка xray
UA = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
      'Chrome/143.0.0.0 Safari/537.36')

PAGE_TIMEOUT = 30
ANSWER_TIMEOUT = 120        # Gemini иногда думает больше минуты
BUSY_HOST = 'www.gstatic.com'
BUSY_EVERY = 3
MAX_BODY = 8 * 1048576
RECHECK = 300               # после неудачи — повтор через 5 минут, не дожидаясь interval
REFUSALS = 2                # отказов Google подряд до алерта
FAILURES = 3                # любых неудач подряд до алерта
WORKERS = 2                 # с одного выхода не должно идти много запросов сразу: Google ставит капчу
TICK = 10

# Итог числом — для алерта и дашборда (render.GEMINI_REASONS)
OK, REFUSED, CAPTCHA, NO_ANSWER, UNKNOWN = 0, 1, 2, 3, 4

_BL = re.compile(r'"cfb2h":"([^"]+)"')
_SID = re.compile(r'"FdrFJe":"([^"]+)"')
_ERRORS = re.compile(r'BardErrorInfo",\[(\d+)')
_PLACE = re.compile(r'\\"([^"\\]+)\\",\\"SWML_DESCRIPTION')
_SORRY = re.compile(r'https://[^/"\s]*google\.[a-z.]+/sorry/', re.I)


# ── один запрос через SOCKS-порт хоста ───────────────────────

def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('SOCKS закрыл соединение')
        buf += chunk
    return buf


def tunnel(port, host, timeout):
    """TLS до host:443 через SOCKS5 без логина на 127.0.0.1:port."""
    sock = socket.create_connection(('127.0.0.1', port), timeout=timeout)
    try:
        sock.sendall(b'\x05\x01\x00')
        if _recv_exact(sock, 2) != b'\x05\x00':
            raise ConnectionError('SOCKS не принял вход')
        name = host.encode()
        sock.sendall(b'\x05\x01\x00\x03' + bytes([len(name)]) + name + (443).to_bytes(2, 'big'))
        rep = _recv_exact(sock, 4)
        if rep[1] != 0:
            raise ConnectionError(f'SOCKS отказ {rep[1]}')
        _recv_exact(sock, {1: 4, 4: 16}.get(rep[3]) or _recv_exact(sock, 1)[0])
        _recv_exact(sock, 2)
        return ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def request(port, method, path, jar, body=None, headers=None, timeout=PAGE_TIMEOUT, enough=None):
    """(код, Location, текст). jar — куки, пополняется. enough(текст) — можно дальше не читать:
    страница Gemini весит около мегабайта, а нужные поля — в её начале."""
    conn = http.client.HTTPSConnection(HOST, timeout=timeout)
    conn.sock = tunnel(port, HOST, timeout)
    try:
        h = {'User-Agent': UA, 'Accept-Language': 'en-US,en;q=0.9', 'Accept-Encoding': 'gzip', **(headers or {})}
        if jar:
            h['Cookie'] = '; '.join(f'{k}={v}' for k, v in jar.items())
        conn.request(method, path, body, h)
        resp = conn.getresponse()
        for c in resp.headers.get_all('Set-Cookie') or []:
            k, _, v = c.split(';', 1)[0].partition('=')
            jar[k.strip()] = v
        unzip = zlib.decompressobj(31) if resp.getheader('Content-Encoding') == 'gzip' else None
        data, deadline = b'', time.monotonic() + timeout
        while len(data) < MAX_BODY:
            chunk = resp.read1(65536)
            if not chunk:
                break
            data += unzip.decompress(chunk) if unzip else chunk
            if enough and enough(data.decode('utf-8', 'replace')):
                break
            if time.monotonic() > deadline:
                raise TimeoutError
        return resp.status, resp.getheader('Location') or '', data.decode('utf-8', 'replace')
    finally:
        conn.close()


class Busy:
    """Пока Gemini думает, по соединению не идёт ни байта, а Hysteria (QUIC) рвёт молчащее
    соединение секунд через десять. У клиента рядом всегда есть другой трафик — здесь его
    заменяет пустой запрос раз в BUSY_EVERY секунд через тот же хост."""

    def __init__(self, port):
        self.port, self.stop = port, threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        conn = None
        while not self.stop.wait(BUSY_EVERY):
            try:
                if conn is None:
                    conn = http.client.HTTPSConnection(BUSY_HOST, timeout=10)
                    conn.sock = tunnel(self.port, BUSY_HOST, 10)
                conn.request('GET', '/generate_204', headers={'User-Agent': UA})
                conn.getresponse().read()
            except (OSError, http.client.HTTPException):    # не вышло — ответ Gemini покажет сам
                if conn is not None:
                    conn.close()
                conn = None
        if conn is not None:
            conn.close()

    def __enter__(self):
        self.thread.start()

    def __exit__(self, *exc):
        self.stop.set()


def verdict(status, location, text):
    """Ответ на сообщение → (итог, место выхода). 1060 решает первым: длинный ответ может
    начаться с кадра, который ещё не реплика."""
    if '1060' in _ERRORS.findall(text):
        return REFUSED, ''
    place = _PLACE.search(text)
    if place:
        return OK, place[1]
    if status >= 400:
        return NO_ANSWER, ''
    return UNKNOWN, ''


def ask(port, send=request, busy=Busy):
    """(итог, место) — одна проверка через SOCKS-порт хоста."""
    jar = {}
    try:
        status, location, page = send(port, 'GET', PAGE, jar,
                                      enough=lambda t: _BL.search(t) and _SID.search(t))
        if _SORRY.search(location):
            return CAPTCHA, ''
        bl, sid = _BL.search(page), _SID.search(page)
        if not (bl and sid):
            return (NO_ANSWER if status >= 400 else UNKNOWN), ''
        query = urllib.parse.urlencode({'bl': bl[1], 'f.sid': sid[1], 'hl': 'en',
                                        '_reqid': random.randint(100000, 999999), 'rt': 'c'})
        body = urllib.parse.urlencode({'f.req': json.dumps([None, json.dumps([['hi'], None, None])])})
        with busy(port):
            answer = send(port, 'POST', f'{SEND}?{query}', jar, body, {
                'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8', 'Origin': f'https://{HOST}',
                'Referer': f'https://{HOST}/', 'X-Same-Domain': '1'}, timeout=ANSWER_TIMEOUT)
        return verdict(*answer)
    except (OSError, http.client.HTTPException, zlib.error):
        return NO_ANSWER, ''


# ── цикл ─────────────────────────────────────────────────────

def hosts(url=CHECKER_API):
    """{название: (порт SOCKS, работает ли хост, id)} из API xray-checker."""
    with urllib.request.urlopen(url, timeout=10) as r:
        data = json.load(r).get('data') or []
    return {p['name']: (int(p['proxyPort']), bool(p.get('online')), p.get('stableId'))
            for p in data if p.get('name') and p['name'] != 'rwmon-empty'}


def advance(prev, code, place, now, interval):
    """Новое состояние хоста. fail — итог, о котором пора сообщить (0 — не о чем)."""
    prev = prev or {}
    if code == UNKNOWN:         # ни работает, ни сломан: прежний вывод и счётчики не трогаем
        return {**prev, 'code': UNKNOWN, 'place': '', 'at': now, 'next': now + interval}
    if code == OK:
        return {'code': OK, 'place': place, 'at': now, 'next': now + interval, 'refused': 0, 'failed': 0, 'fail': 0}
    refused = prev.get('refused', 0) + 1 if code == REFUSED else 0
    failed = prev.get('failed', 0) + 1
    confirmed = refused >= REFUSALS or failed >= FAILURES
    fail = code if confirmed else prev.get('fail', 0)
    return {'code': code, 'place': '', 'at': now, 'refused': refused, 'failed': failed, 'fail': fail,
            # подтверждено — дальше в обычном темпе, чтобы не долбить отказывающий адрес
            'next': now + (interval if confirmed else min(RECHECK, interval))}


class Checker:
    def __init__(self, cfg, hosts=hosts, ask=ask):
        self.cfg, self._hosts, self._ask = cfg, hosts, ask
        self.path = os.path.join(cfg.data_dir, 'gemini.json')
        self.state = read_json(self.path, {})       # название → состояние (advance)
        self.lock = threading.Lock()
        self.warned = ''

    def due(self, found, now):
        """Работающие хосты, которым пора: кто ждёт дольше — первым."""
        ready = [n for n, (_, online, _) in found.items()
                 if online and n not in self.cfg.gemini_exclude and self.state.get(n, {}).get('next', 0) <= now]
        return sorted(ready, key=lambda n: self.state.get(n, {}).get('next', 0))

    def run_once(self):
        """Одна порция проверок. True — что-то проверяли."""
        found = self._hosts()
        batch = self.due(found, time.time())[:WORKERS]
        if batch:
            with ThreadPoolExecutor(WORKERS) as pool:
                results = list(pool.map(lambda n: self._ask(found[n][0]), batch))
            after = self._hosts()
        with self.lock:
            if found:                                # пустой список — checker ещё не загрузился
                for name in [n for n in self.state if n not in found or n in self.cfg.gemini_exclude]:
                    del self.state[name]
            for name, (code, place) in zip(batch, results if batch else ()):
                # список хостов сменился во время проверки: порт мог достаться другому хосту;
                # хост упал — это не про Gemini
                if after.get(name) != found[name]:
                    continue
                old = self.state.get(name) or {}
                new = advance(old, code, place, time.time(), self.cfg.gemini_interval)
                if old.get('fail', 0) != new.get('fail', 0) or old.get('code') != code:
                    log('gemini', f'{name}: {TEXT[code]}{" — " + place if place else ""}')
                self.state[name] = new
            if batch:
                write_json(self.path, self.state)
        return bool(batch)

    def loop(self):
        while True:
            busy = False
            try:
                busy = self.run_once()
                self.warned = ''
            except Exception as e:                   # проверка не должна ронять reporter
                if str(e) != self.warned:
                    log('gemini', f'проверка не прошла: {e!r}')
                    self.warned = str(e)
            time.sleep(1 if busy else TICK)

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()
        log('gemini', f'проверка Gemini через каждый хост раз в {self.cfg.gemini_interval // 60} мин')

    def lines(self, lines):
        with self.lock:
            items = sorted(self.state.items())
        for name, s in items:
            lines.add('rwmon_gemini_code', {'name': name}, s['code'])
            lines.add('rwmon_gemini_fail', {'name': name}, s.get('fail', 0))
            lines.add('rwmon_gemini_checked_timestamp_seconds', {'name': name}, int(s['at']))
            if s.get('place'):
                lines.add('rwmon_gemini_place', {'name': name, 'place': s['place']}, 1)


TEXT = {OK: 'отвечает', REFUSED: 'Google отказывает этому IP (ошибка 1060)', CAPTCHA: 'Google показывает капчу',
        NO_ANSWER: 'нет ответа', UNKNOWN: 'непонятный ответ'}
