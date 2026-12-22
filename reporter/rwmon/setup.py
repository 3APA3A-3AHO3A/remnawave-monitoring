"""Мастер настройки: python -m rwmon setup (запускает install.sh).

Спрашивает адрес панели, токен, пользователя и Telegram, сразу проверяет каждый ответ
и пишет config.toml и .env. Сам в панели ничего не меняет: только читает.
  setup              — новая настройка
  setup --add-panel  — дописать ещё одну панель в готовый config.toml
"""
import getpass
import json
import os
import re
import secrets
import shutil
import socket
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

from . import bot, config, links
from .clients import USER_AGENT, Remnawave

OUT = os.environ.get('RWMON_SETUP_DIR', '/setup')
LOCAL_PANEL = 'http://127.0.0.1:3000'
WAIT_CHAT = 180          # сколько секунд ждать сообщения боту
USER_NAME = 'monitoring'
PORTS = (('GRAFANA_PORT', 3300), ('PROMETHEUS_PORT', 9090), ('REPORTER_PORT', 9105))

# Права токена, как они называются в панели
RIGHTS = '''  Users            → Get user by username
  Subscriptions    → Get Raw Subscription by Short UUID
  Nodes            → Get nodes
  Hosts            → Get hosts
  Config Profiles  → Get config profiles, Get computed config profile by uuid
  Connections      → Request Geocheck for Node, Get Geocheck for Node by Job ID
  System           → Get Stats, Get Nodes Metrics, Get Stats Digest,
                     Get Remnawave Information, Get Remnawave Health'''


class Cancel(SystemExit):
    pass


# ── ввод и вывод ─────────────────────────────────────────────

def say(text=''):
    print(text, flush=True)


def ask(text, default=''):
    hint = f' [{default}]' if default else ''
    try:
        return input(f'{text}{hint}: ').strip() or default
    except (EOFError, KeyboardInterrupt):
        raise Cancel('\nНастройка прервана, файлы не изменены.') from None


def ask_secret(text):
    """Токен не показывается на экране; после вставки пишем длину, чтобы было видно, что он принят."""
    while True:
        try:
            value = getpass.getpass(f'{text} (на экране не виден): ').strip()
        except (EOFError, KeyboardInterrupt):
            raise Cancel('\nНастройка прервана, файлы не изменены.') from None
        if value:
            say(f'  принято, символов: {len(value)}')
            return value
        say('  Пусто. Вставьте значение и нажмите Enter.')


def yes(text, default=True):
    while True:
        a = ask(f'{text} ({"Д/н" if default else "д/Н"})').lower()
        if not a:
            return default
        if a[0] in 'дyl':            # l — «д» в английской раскладке
            return True
        if a[0] in 'нn':
            return False


def choose(text, options, default=1):
    for i, o in enumerate(options, 1):
        say(f'  {i}) {o}')
    while True:
        a = ask(text, str(default))
        if a.isdigit() and 1 <= int(a) <= len(options):
            return int(a) - 1
        say(f'  Введите число от 1 до {len(options)}.')


def q(value):
    """Строка для TOML."""
    return json.dumps(str(value), ensure_ascii=False)


# ── панель ───────────────────────────────────────────────────

def panel_answers(url=LOCAL_PANEL):
    """Отвечает ли по адресу панель: любой ответ HTTP, в том числе «нет доступа»."""
    req = urllib.request.Request(url + '/api/system/stats', headers={
        'User-Agent': USER_AGENT, 'X-Forwarded-For': '127.0.0.1', 'X-Forwarded-Proto': 'https'})
    try:
        urllib.request.urlopen(req, timeout=4).close()
        return True
    except urllib.error.HTTPError as e:
        return e.code in (401, 403)
    except OSError:
        return False


def parse_url(text):
    """Адрес панели из того, что вставили: (адрес, заголовки). Вход вида
    https://panel.example.com/auth/login?key=value — у панели закрыт доступ без cookie."""
    text = text.strip()
    if '://' not in text:
        text = 'https://' + text
    u = urllib.parse.urlsplit(text)
    if u.scheme not in ('http', 'https') or not u.hostname:
        return '', {}
    headers = {}
    pairs = urllib.parse.parse_qsl(u.query)
    if len(pairs) == 1:
        headers['Cookie'] = f'{pairs[0][0]}={pairs[0][1]}'
    return f'{u.scheme}://{u.netloc}', headers


def make_panel(pid, title, url, token, headers, user=USER_NAME, tag=links.ALL_HOSTS):
    data = {'panel': [{'id': pid, 'title': title, 'api_url': url, 'api_token': token, 'headers': headers,
                       'monitor_user': user, 'host_tag': tag,
                       'telegram': {'bot_token': '-', 'chat_id': '-'}}]}
    return config.parse(data, env={}).panels[0]


def explain(e):
    """Ошибка API → что с ней делать."""
    text = str(e)
    if 'HTTP 401' in text:
        return 'токен не подошёл'
    if 'HTTP 403' in text:
        return 'у токена нет этого права'
    if 'HTTP 404' in text:
        return 'не найдено'
    if 'нет ответа' in text:
        return 'панель не отвечает по этому адресу'
    if 'неожиданный ответ' in text or 'не JSON' in text:
        return 'по этому адресу отвечает не API панели (возможно, доступ к ней закрыт cookie)'
    return text[:200]


def check_rights(rw):
    """Проверяет права токена чтением. Возвращает (можно ли продолжать, список строк)."""
    ok, lines = True, []

    def geocheck():
        try:
            rw._call('GET', '/api/connections/geocheck/0')
        except Exception as e:
            if 'HTTP 401' in str(e) or 'HTTP 403' in str(e):
                raise                      # такого задания нет — это нормально, важно только право

    def computed():
        for p in rw.config_profiles()[:1]:
            rw.computed_config(p.get('uuid'))

    for name, need, fn, without in (
            ('Nodes: Get nodes', True, rw.nodes, ''),
            ('System: Get Nodes Metrics', True, rw.nodes_metrics, ''),
            ('System: Get Stats', True, rw.stats, ''),
            ('System: Get Remnawave Information', False, rw.metadata, 'не будет версии панели'),
            ('System: Get Remnawave Health', False, rw.health, 'не будет данных о здоровье панели'),
            ('Hosts: Get hosts', False, rw.hosts, 'не будет понятно, сломан вход или сама нода'),
            ('Config Profiles: Get config profiles, Get computed config', False, computed,
             'удалённые прокси проверяться не будут'),
            ('Connections: Geocheck', False, geocheck, 'не будет отчёта GeoCheck')):
        try:
            fn()
            lines.append(f'  ✓ {name}')
        except Exception as e:
            ok = ok and not need
            lines.append(f'  {"✗" if need else "!"} {name}: {explain(e)}' + (f' — {without}' if without else ''))
            if 'HTTP 401' in str(e) or 'нет ответа' in str(e) or 'неожиданный ответ' in str(e):
                return False, lines        # дальше будет то же самое
    return ok, lines


def has_tag(rw, user, tag):
    raw = rw.raw_subscription(rw.user_by_username(user)['shortUuid']).get('resolvedProxyConfigs') or []
    return any(tag in ((c.get('metadata') or {}).get('tags') or []) for c in raw)


def ask_connection(pid):
    """Адрес и токен: спрашиваем, пока панель не ответит."""
    default = LOCAL_PANEL if panel_answers() else ''
    if default:
        say('Панель найдена на этом сервере. Нажмите Enter, если нужна она.')
    while True:
        url, headers = parse_url(ask('Адрес панели, например https://panel.example.com', default) or '')
        if not url:
            say('  Не похоже на адрес. Скопируйте его из строки браузера.')
            continue
        say('\nНужен API-токен: в панели «Настройки» → «API-токены» → создать.')
        say('Отметьте только эти права, все они на чтение, кроме запуска GeoCheck:\n' + RIGHTS + '\n')
        token = ask_secret('API-токен')
        while True:
            rw = Remnawave(make_panel(pid, 'Панель', url, token, headers))
            say('Проверяю доступ…')
            ok, lines = check_rights(rw)
            say('\n'.join(lines))
            partial = ok and any(x.startswith('  !') for x in lines)
            if ok and not partial:
                return url, token, headers
            if partial:
                what = choose('Что делаем', ['продолжить так, права можно добавить позже',
                                             'я добавил права, проверить ещё раз', 'ввести адрес и токен заново'])
                if what == 0:
                    return url, token, headers
                what -= 1
            else:
                what = choose('Что делаем', ['я исправил в панели, проверить ещё раз', 'ввести адрес и токен заново'])
            if what == 1:
                break


def ask_user(pid, url, token, headers):
    """Пользователь, от имени которого проверяются хосты, и какие хосты брать."""
    say('\nМониторинг подключается к хостам как обычный клиент, для этого нужен отдельный пользователь.')
    say(f'Создайте в панели пользователя «{USER_NAME}»: без лимита трафика и срока, во всех сквадах,')
    say('хосты которых нужно проверять. Уже есть подходящий — введите его имя.')
    while True:
        user = ask('Имя пользователя в панели', USER_NAME)
        rw = Remnawave(make_panel(pid, 'Панель', url, token, headers, user))
        try:
            tag = 'MONITORING' if has_tag(rw, user, 'MONITORING') else links.ALL_HOSTS
            found = links.panel_links(rw, make_panel(pid, 'Панель', url, token, headers, user, tag))
        except Exception as e:
            say(f'  ✗ {explain(e)}. Проверьте имя пользователя и права Users и Subscriptions у токена.')
            continue
        if not found:
            say('  ✗ У пользователя нет хостов. Добавьте его в сквады с хостами. Если в панели включён '
                'лимит устройств (HWID), нужно одно свободное место.')
            continue
        names = [e['host'] for e in found]
        say(f'  ✓ Хостов: {len(names)} — ' + ', '.join(names[:12]) + (' и другие' if len(names) > 12 else ''))
        if tag == links.ALL_HOSTS:
            say('  Проверяться будут все. Один хост — около 30–60 МБ трафика в месяц.')
            if yes('Проверять все хосты?'):
                return user, tag
            say('  Тогда поставьте в панели тег MONITORING на хосты, которые нужно проверять.')
            ask('Готово? Нажмите Enter')
            if not has_tag(rw, user, 'MONITORING'):
                say('  Тегов пока нет. Проверки начнутся в течение 10 минут после того, как они появятся.')
            return user, 'MONITORING'
        say('  Взяты хосты с тегом MONITORING.')
        return user, tag


def ask_panel(taken=()):
    pid = next(x for x in ['main'] + [f'panel{i}' for i in range(2, 99)] if x not in taken)
    title = ask('Название панели для сообщений и графиков', 'Основная' if pid == 'main' else pid)
    url, token, headers = ask_connection(pid)
    user, tag = ask_user(pid, url, token, headers)
    return {'id': pid, 'title': title, 'api_url': url, 'api_token': token, 'headers': headers,
            'monitor_user': user, 'host_tag': tag}


# ── Telegram ─────────────────────────────────────────────────

def chats_from(updates):
    """Чаты из обновлений бота: {(chat_id, topic): (название, id отправителя или None)}."""
    out = {}
    for u in updates:
        m = u.get('message') or u.get('channel_post') or u.get('my_chat_member') or {}
        chat = m.get('chat') or {}
        if not chat.get('id'):
            continue
        topic = str(m.get('message_thread_id') or '') if m.get('is_topic_message') else ''
        title = chat.get('title') or 'личный чат ' + (chat.get('first_name') or '')
        sender = m.get('from') or {}
        out[(str(chat['id']), topic)] = (title.strip() + (f', тема {topic}' if topic else ''),
                                         None if sender.get('is_bot') else sender.get('id'))
    return out


def ask_telegram():
    say('\nНужен отдельный бот, которым больше ничто не пользуется.')
    say('Создайте его в Telegram у @BotFather командой /newbot и скопируйте токен.')
    while True:
        token = ask_secret('Токен бота')
        if not re.fullmatch(r'\d+:[\w-]{30,}', token):
            say('  Токен выглядит так: 123456789:AAE… Скопируйте его целиком.')
            continue
        api = bot.Api(token)
        try:
            me = api.call('getMe', {})
            hook = api.call('getWebhookInfo', {}).get('url')
        except Exception as e:
            say(f'  ✗ Telegram не принял токен: {str(e).replace(token, "…")[:200]}')
            continue
        if hook:
            say(f'  ✗ Бота @{me.get("username")} уже использует другой сервис. Создайте нового.')
            continue
        break
    name = me.get('username')
    say(f'  ✓ Бот @{name}\n')
    say('Куда присылать сообщения?')
    say(f'  • себе: откройте https://t.me/{name} и нажмите «Запустить»;')
    say(f'  • в группу: добавьте в неё бота и напишите /start@{name} (в нужной теме, если они есть).')
    while True:
        ask('Сделали? Нажмите Enter')
        chat, topic, admin = find_chat(api)
        if not chat:
            chat = ask('Сообщение не пришло. Введите ID чата вручную или нажмите Enter, чтобы повторить')
            if not chat:
                continue
            topic = ask('ID темы в группе (если тем нет, нажмите Enter)')
            admin = int(chat) if chat.isdigit() else None      # личный чат: ID чата — это ID человека
        try:
            api.call('sendMessage', {'chat_id': chat, 'text': '✅ Мониторинг подключён. Сообщения будут приходить сюда.',
                                     **({'message_thread_id': int(topic)} if topic.isdigit() else {})})
        except Exception as e:
            say(f'  ✗ Не удалось написать в этот чат: {str(e)[:200]}')
            continue
        if yes('Отправил туда проверочное сообщение. Пришло?'):
            if not admin:
                say('  ! Кто пишет, я не узнал, поэтому сообщения будут без кнопок. Чтобы кнопки появились,')
                say('    добавьте в config.toml блок [bot] со своим ID в admins (пример — в config.full.example.toml).')
            return {'token': token, 'chat': chat, 'topic': topic, 'admin': admin}


def find_chat(api):
    say('Жду сообщение…')
    deadline = time.monotonic() + WAIT_CHAT
    while time.monotonic() < deadline:
        try:
            found = chats_from(api.call('getUpdates', {
                'timeout': 10, 'allowed_updates': ['message', 'channel_post', 'my_chat_member']}, timeout=20))
        except Exception as e:
            say(f'  Telegram: {str(e)[:200]}')
            break
        if found:
            keys = list(found)
            i = choose('Какой чат', [found[k][0] for k in keys], len(keys)) if len(keys) > 1 else 0
            say(f'  ✓ {found[keys[i]][0]}')
            return keys[i][0], keys[i][1], found[keys[i]][1]
    return '', '', None


# ── файлы ────────────────────────────────────────────────────

def panel_toml(p, telegram=None):
    out = ['[[panel]]', f'id = {q(p["id"])}', f'title = {q(p["title"])}', f'api_url = {q(p["api_url"])}',
           f'api_token = {q(p["api_token"])}', f'monitor_user = {q(p["monitor_user"])}',
           f'host_tag = {q(p["host_tag"])}' + ('          # "*" — все хосты этого пользователя'
                                               if p['host_tag'] == links.ALL_HOSTS else '')]
    if p['headers']:
        out.append('headers = { ' + ', '.join(f'{q(k)} = {q(v)}' for k, v in p['headers'].items()) + ' }')
    if telegram:
        out += ['[panel.telegram]'] + [f'{k} = {q(telegram.get(k, ""))}' for k in ('bot_token', 'chat_id', 'topic_id')]
    return '\n'.join(out) + '\n'


def config_toml(panel, tg, node_exporter=False):
    out = ['# Настройки мониторинга. После изменений: ./apply.sh',
           '# Все остальные возможности с пояснениями: config.full.example.toml', '',
           '[telegram]', f'bot_token = {q(tg["token"])}', f'chat_id = {q(tg["chat"])}']
    if tg['topic']:
        out.append(f'topic_id = {q(tg["topic"])}')
    if tg['admin']:
        out += ['', '# Кнопки под сообщениями и команды /status, /mutes, /settings',
                '[bot]', f'token = {q(tg["token"])}', f'admins = [{int(tg["admin"])}]      # кому можно нажимать']
    if node_exporter:
        out += ['', '# Диск, память и соединения на серверах нод (на нодах — node/install.sh)',
                '[node_exporter]', 'port = 9100']
    return '\n'.join(out) + '\n\n' + panel_toml(panel)


def free_port(port):
    """Первый свободный порт на 127.0.0.1, начиная с port."""
    for p in range(port, port + 50):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', p))
                return p
            except OSError:
                continue
    return port


def env_text(password, ports):
    return '\n'.join(['# Порты и вход в Grafana. Все порты открыты только на 127.0.0.1.',
                      *(f'{k}={v}' for k, v in ports.items()),
                      'GRAFANA_DOMAIN=',
                      '# Логин и пароль применяются только при первом запуске Grafana',
                      'GRAFANA_ADMIN_USER=admin', f'GRAFANA_ADMIN_PASSWORD={password}',
                      'PROMETHEUS_RETENTION=90d', 'PROMETHEUS_RETENTION_SIZE=2GB']) + '\n'


def write_secret(path, text):
    """Файл с правами 600 и тем же владельцем, что у папки. Прежний остаётся рядом с датой в имени."""
    if os.path.exists(path):
        copy = f'{path}.bak-{time.strftime("%Y%m%d-%H%M%S")}'
        shutil.copy2(path, copy)
        st = os.stat(path)
        os.chown(copy, st.st_uid, st.st_gid)
        say(f'Прежний файл сохранён: {os.path.basename(copy)}')
    # содержимое меняем на месте: файл подключён к контейнерам по своему inode
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(text)
    os.chmod(path, 0o600)
    st = os.stat(os.path.dirname(path) or '.')
    os.chown(path, st.st_uid, st.st_gid)


def add_panel(folder):
    path = os.path.join(folder, 'config.toml')
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read()
        data = tomllib.loads(text)
        config.parse(data, env={})
    except FileNotFoundError:
        raise Cancel('config.toml ещё нет — сначала запустите ./install.sh') from None
    say('Добавляю ещё одну панель. Сообщения пойдут в тот же чат, что и у первой.\n')
    panels = data['panel']
    panel = ask_panel({p.get('id') for p in panels})
    telegram = None if data.get('telegram') else panels[0].get('telegram')
    text = text.rstrip('\n') + '\n\n' + panel_toml(panel, telegram)
    config.parse(tomllib.loads(text), env={})
    write_secret(path, text)
    say(f'\n✓ Панель «{panel["title"]}» добавлена.')
    return 0


def run(argv=(), folder=OUT):
    if '--add-panel' in argv:
        return add_panel(folder)
    say('Настройка займёт около 5 минут. Понадобятся: доступ к панели Remnawave и Telegram.')
    say('В панели мастер ничего не меняет. Прервать: Ctrl+C.\n')
    say('── 1 из 3. Панель ──')
    panel = ask_panel()
    say('\n── 2 из 3. Telegram ──')
    tg = ask_telegram()
    say('\n── 3 из 3. Серверы нод ──')
    say('По желанию: графики диска, памяти и соединений каждой ноды и ранние предупреждения.')
    say('Для этого на каждой ноде нужно выполнить одну команду, она будет в конце.')
    nodes = yes('Включить?', default=False)

    text = config_toml(panel, tg, nodes)
    config.parse(tomllib.loads(text), env={})          # то, что записываем, точно читается
    write_secret(os.path.join(folder, 'config.toml'), text)
    env_path = os.path.join(folder, '.env')
    if not os.path.exists(env_path):                   # пароль Grafana задаётся один раз
        ports, taken = {}, set()
        for key, port in PORTS:
            p = free_port(port)
            while p in taken:
                p = free_port(p + 1)
            taken.add(p)
            ports[key] = p
        write_secret(env_path, env_text(secrets.token_urlsafe(15), ports))
    say('\n✓ Настройки записаны.')
    return 0
