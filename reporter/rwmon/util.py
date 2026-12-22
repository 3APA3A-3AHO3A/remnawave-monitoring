import html
import ipaddress
import json
import re
import os
import socket
import tempfile
import time
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc)


def log(where, msg):
    print(f'{now():%Y-%m-%d %H:%M:%S} [{where}] {msg}', flush=True)


def esc(text):
    return html.escape(str(text), quote=False)


def read_json(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as e:
        log('state', f'не удалось прочитать {path}: {e}')
        return default


def write_json(path, data):
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix='.tmp-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except BaseException:            # диск полон — не оставлять обрывки
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def gb(n):
    """Байты → «1.08 ТБ» / «12.3 ГБ» / «850 МБ»."""
    if n is None:
        return '—'
    if n >= 1e12:
        return f'{n / 1e12:.2f} ТБ'
    if n >= 1e9:
        return f'{n / 1e9:.1f} ГБ'
    if n >= 1e6:
        return f'{n / 1e6:.0f} МБ'
    return f'{n / 1e3:.0f} КБ'


def minutes(m):
    m = int(round(m))
    if m < 60:
        return f'{m} мин'
    return f'{m // 60} ч {m % 60:02d} мин'


def promql_regex(values):
    """Список строк → регулярка для PromQL `a|b\\.c` в обратных кавычках
    (raw-строка: обратные слэши не надо удваивать, кавычки внутри не мешают)."""
    body = '|'.join(re.sub(r'([\\.^$|?*+()\[\]{}])', r'\\\1', v) for v in values)
    return '`' + body.replace('`', '') + '`'


def resolve_ip(address, state):
    """Адрес ноды → IPv4 (для сопоставления нод с хостами и пробами). Кэш на час."""
    if not address:
        return ''
    try:
        ipaddress.ip_address(address)
        return address
    except ValueError:
        pass
    cached = state.get('ip:' + address)
    if cached and time.time() - cached[1] < 3600:
        return cached[0]
    try:
        ip = socket.getaddrinfo(address, None, socket.AF_INET)[0][4][0]
    except (OSError, UnicodeError):  # UnicodeError — адрес, который не может быть доменом
        ip = cached[0] if cached else ''
    state['ip:' + address] = (ip, time.time())
    return ip


def node_ip(panel, node, state):
    """IP ноды: из node_address панели (у ноды на сервере самой панели адрес внутренний),
    иначе адрес из панели."""
    own = (getattr(panel, 'node_address', None) or {}).get(str(node.get('name') or ''))
    return resolve_ip(own or str(node.get('address') or ''), state)
