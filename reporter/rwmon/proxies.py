"""Удалённые прокси-аутбаунды (SOCKS5 и HTTP) из конфиг-профилей панелей.

Выходы вроде proxy-us или proxy-eu — это чужие серверы, к которым ноды ходят
по SOCKS или HTTP с логином и паролем. Раз в [proxies] interval секунд reporter
сам подключается к каждому такому серверу как нода и открывает через него
http://icanhazip.com: работает ли, с какого IP выход, сколько времени заняло.

Список прокси — из собранного конфига (computed-config) каждого профиля, к
которому привязана хоть одна нода: новые прокси попадают под проверку сами.
Локальные выходы ноды (127.0.0.1:6000 warp-cli, 172.17.0.1:1080 Psiphon,
интерфейс warp) отсюда не достать — их проверяет cron rwmon-egress на самой
ноде (remnawave-node-setup), результат приходит через node_exporter.

Логин и пароль прокси живут только в памяти reporter: в метрики, журнал и на
диск они не попадают. Прокси, который пускает только IP нод, отсюда будет
«не работает (отказ)» — такой можно убрать в [proxies] exclude.
"""
import base64
import ipaddress
import socket
import threading
import time

from .clients import ApiError
from .util import log

TARGET_HOST = 'icanhazip.com'
TARGET_PORT = 80
TIMEOUT = 10
ATTEMPTS = 2

# Причина сбоя числом — для алерта (render.PROXY_REASONS)
OK, TIMEOUT_ERR, REFUSED, AUTH, PROTO, DNS, OTHER = 0, 1, 2, 3, 4, 5, 9

PROTOCOLS = ('socks', 'http')


def _private(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host in ('localhost',)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _servers(settings):
    """Сервер(ы) аутбаунда в обоих форматах Xray: servers[] и плоский address/port."""
    if not isinstance(settings, dict):
        return []
    out = []
    for s in settings.get('servers') or []:
        if not isinstance(s, dict):
            continue
        user = (s.get('users') or [{}])[0] if s.get('users') else {}
        out.append((s.get('address'), s.get('port'), user.get('user', ''), user.get('pass', '')))
    if not out and settings.get('address'):
        out.append((settings.get('address'), settings.get('port'), settings.get('user', ''), settings.get('pass', '')))
    return [(str(a), int(p), str(u or ''), str(pw or '')) for a, p, u, pw in out if a and p]


def from_config(config):
    """[(tag, protocol, host, port, user, password)] удалённых SOCKS/HTTP-аутбаундов конфига Xray."""
    out = []
    for ob in (config or {}).get('outbounds') or []:
        if not isinstance(ob, dict) or ob.get('protocol') not in PROTOCOLS:
            continue
        for host, port, user, pw in _servers(ob.get('settings')):
            if not _private(host):
                out.append((str(ob.get('tag') or ''), ob['protocol'], host, port, user, pw))
    return out


def discover(cfg, clients):
    """{(protocol, host, port, user): {'tags', 'panels', 'profiles', 'password'}} по всем панелям.
    Одинаковый прокси в нескольких профилях и панелях проверяется один раз."""
    found = {}
    for p in cfg.panels:
        rw = clients[p.id]
        for prof in rw.config_profiles():
            if not prof.get('nodes'):
                continue                 # профиль ни к одной ноде не привязан — его прокси никто не использует
            try:
                computed = rw.computed_config(prof['uuid'])
            except ApiError as e:
                raise ApiError(f'{e} (токену нужно право Config Profiles: Get computed config profile by uuid)') \
                    from None
            for tag, proto, host, port, user, pw in from_config(computed):
                if tag in cfg.proxies_exclude or f'{host}:{port}' in cfg.proxies_exclude:
                    continue
                e = found.setdefault((proto, host, port, user), {'tags': set(), 'panels': set(),
                                                                  'profiles': set(), 'password': pw})
                e['tags'].add(tag)
                e['panels'].add(p.title)
                e['profiles'].add(str(prof.get('name') or ''))
    return found


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('closed')
        buf += chunk
    return buf


class ProxyError(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def _socks5(sock, user, pw):
    methods = b'\x00\x02' if user else b'\x00'
    sock.sendall(b'\x05' + bytes([len(methods)]) + methods)
    ver, method = _recv_exact(sock, 2)
    if ver != 5:
        raise ProxyError(PROTO, 'не SOCKS5')
    if method == 0x02:
        u, p = user.encode(), pw.encode()
        sock.sendall(b'\x01' + bytes([len(u)]) + u + bytes([len(p)]) + p)
        if _recv_exact(sock, 2)[1] != 0:
            raise ProxyError(AUTH, 'неверный логин или пароль')
    elif method != 0x00:
        raise ProxyError(AUTH, 'прокси не принял способ входа')
    host = TARGET_HOST.encode()
    sock.sendall(b'\x05\x01\x00\x03' + bytes([len(host)]) + host + TARGET_PORT.to_bytes(2, 'big'))
    rep = _recv_exact(sock, 4)
    if rep[1] != 0:
        raise ProxyError(REFUSED if rep[1] in (2, 5) else OTHER, f'SOCKS отказ {rep[1]}')
    atyp = rep[3]
    _recv_exact(sock, {1: 4, 4: 16}.get(atyp) or _recv_exact(sock, 1)[0])
    _recv_exact(sock, 2)
    sock.sendall(f'GET / HTTP/1.1\r\nHost: {TARGET_HOST}\r\nUser-Agent: rwmon\r\nConnection: close\r\n\r\n'.encode())


def _http(sock, user, pw):
    auth = ''
    if user:
        token = base64.b64encode(f'{user}:{pw}'.encode()).decode()
        auth = f'Proxy-Authorization: Basic {token}\r\n'
    sock.sendall(f'GET http://{TARGET_HOST}/ HTTP/1.1\r\nHost: {TARGET_HOST}\r\n{auth}'
                 'User-Agent: rwmon\r\nConnection: close\r\n\r\n'.encode())


def _read_ip(sock):
    data = b''
    while len(data) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b'\r\n\r\n')
    status = head.split(b' ', 2)
    code = int(status[1]) if len(status) > 1 and status[1].isdigit() else 0
    if code == 407:
        raise ProxyError(AUTH, 'неверный логин или пароль')
    if code != 200:
        raise ProxyError(OTHER, f'ответ HTTP {code}')
    text = body.decode(errors='replace').strip().splitlines()
    ip = text[-1].strip() if text else ''
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise ProxyError(PROTO, 'в ответе нет IP') from None


def check_one(proto, host, port, user, pw, timeout=TIMEOUT, connect=socket.create_connection):
    """{'up', 'code', 'latency', 'ip', 'error'} — одна попытка."""
    started = time.monotonic()
    try:
        with connect((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            (_socks5 if proto == 'socks' else _http)(sock, user, pw)
            ip = _read_ip(sock)
    except ProxyError as e:
        return {'up': 0, 'code': e.code, 'error': str(e)}
    except socket.gaierror:
        return {'up': 0, 'code': DNS, 'error': 'адрес прокси не найден в DNS'}
    except (socket.timeout, TimeoutError):
        return {'up': 0, 'code': TIMEOUT_ERR, 'error': 'таймаут'}
    except ConnectionRefusedError:
        return {'up': 0, 'code': REFUSED, 'error': 'соединение отклонено'}
    except (ConnectionError, OSError) as e:
        return {'up': 0, 'code': OTHER, 'error': type(e).__name__}
    return {'up': 1, 'code': OK, 'latency': time.monotonic() - started, 'ip': ip}


def check(proto, host, port, user, pw, attempts=ATTEMPTS, delay=3, **kw):
    """Одна случайная неудача — ещё не сбой: до attempts попыток."""
    res = None
    for i in range(attempts):
        res = check_one(proto, host, port, user, pw, **kw)
        if res['up']:
            return res
        if i + 1 < attempts:
            time.sleep(delay)
    return res


class Checker:
    """Фоновый цикл: раз в interval обновляет список прокси и проверяет каждый."""

    def __init__(self, cfg, clients):
        self.cfg, self.clients = cfg, clients
        self.results = {}           # ключ прокси → (сведения, результат)
        self.lock = threading.Lock()
        self.warned = ''

    def run_once(self):
        try:
            found = discover(self.cfg, self.clients)
            self.warned = ''
        except Exception as e:
            if str(e) != self.warned:
                log('proxies', f'список прокси не обновлён: {e}')
                self.warned = str(e)
            with self.lock:
                found = {k: info for k, (info, _) in self.results.items()}
        out = {}
        for key, info in found.items():
            proto, host, port, user = key
            out[key] = (info, check(proto, host, port, user, info['password']))
        with self.lock:
            self.results = out

    def loop(self):
        while True:
            started = time.time()
            try:
                self.run_once()
            except Exception as e:      # проверка прокси не должна ронять reporter
                log('proxies', f'ошибка проверки: {e!r}')
            time.sleep(max(5, self.cfg.proxies_interval - (time.time() - started)))

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()
        log('proxies', f'удалённые прокси из профилей: проверка раз в {self.cfg.proxies_interval} с')

    def lines(self, lines):
        with self.lock:
            items = list(self.results.items())
        for (proto, host, port, _), (info, res) in sorted(items, key=lambda x: x[0][1:3]):
            labels = {'tag': ', '.join(sorted(t for t in info['tags'] if t)) or f'{host}:{port}',
                      'server': f'{host}:{port}', 'protocol': proto,
                      'panels': ', '.join(sorted(info['panels'])),
                      'profiles': ', '.join(sorted(info['profiles']))}
            lines.add('rwmon_proxy_up', labels, res['up'])
            lines.add('rwmon_proxy_error_code', labels, res['code'])
            if res['up']:
                lines.add('rwmon_proxy_latency_seconds', labels, round(res['latency'], 3))
                lines.add('rwmon_proxy_exit_info', {**labels, 'ip': res['ip']}, 1)
