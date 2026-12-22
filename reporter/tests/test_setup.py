"""Мастер настройки: разбор ответов, запись файлов и полный проход на поддельной панели."""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
import tomllib
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from rwmon import config, links, setup  # noqa: E402
from rwmon.__main__ import ports_check, ports_fix  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), '..', '..')
BOT = '123456789:' + 'A' * 35


def vless(ip):
    return {'tag': 'proxy', 'protocol': 'vless',
            'settings': {'vnext': [{'address': ip, 'port': 443, 'users': [{'id': 'u'}]}]},
            'streamSettings': {'network': 'tcp', 'security': 'reality', 'realitySettings': {'publicKey': 'k'}}}


def host(name, *tags):
    return {'finalRemark': name, 'metadata': {'remark': name, 'tags': list(tags)}}


RAW = [host('Node 1'), host('Node 2'), host('LTE', 'MONITORING_LITE'), host('Auto')]
JSON = [{'remarks': 'Node 1', 'outbounds': [vless('7.7.8.1'), {'protocol': 'freedom', 'tag': 'direct'}]},
        {'remarks': 'Node 2', 'outbounds': [vless('7.7.8.2')]},
        {'remarks': 'LTE', 'outbounds': [vless('7.7.8.3')]},
        {'remarks': 'Auto', 'outbounds': [vless('7.7.8.1'), dict(vless('7.7.8.2'), tag='proxy-2')],
         'routing': {'balancers': [{'tag': 'b'}]}}]


class Panel(BaseHTTPRequestHandler):
    """Панель: одно право у токена можно отобрать (denied)."""
    denied = ()

    def do_GET(self):
        path = self.path.split('?')[0]
        replies = {
            '/api/nodes': [], '/api/hosts': [], '/api/system/stats': {}, '/api/system/metadata': {},
            '/api/system/nodes/metrics': {'nodes': []}, '/api/system/health': {'runtimeMetrics': []},
            '/api/config-profiles': {'configProfiles': [{'uuid': 'p1', 'name': 'Default'}]},
            '/api/config-profiles/p1/computed-config': {'config': {}},
            '/api/users/by-username/monitoring': {'shortUuid': 'abc'},
            '/api/subscriptions/by-short-uuid/abc/raw': {'resolvedProxyConfigs': RAW},
        }
        if self.headers.get('Authorization') != 'Bearer good':
            return self.reply(401, {})
        if path in self.denied:
            return self.reply(403, {})
        if path == '/api/sub/abc/json':
            return self.reply(200, JSON)
        if path in replies:
            return self.reply(200, {'response': replies[path]})
        return self.reply(404, {})

    def reply(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class FakeApi:
    sent = []

    def __init__(self, token):
        pass

    def call(self, method, params, timeout=30):
        if method == 'getMe':
            return {'username': 'mon_bot'}
        if method == 'getWebhookInfo':
            return {'url': ''}
        if method == 'getUpdates':
            return [{'update_id': 1, 'message': {'chat': {'id': 555, 'first_name': 'Анна'}, 'from': {'id': 555}}}]
        self.sent.append((method, params))
        return {}


class SelectAllTest(unittest.TestCase):
    def test_all_hosts(self):
        """host_tag = "*": все хосты, кроме балансировщика, лёгких и исключённых."""
        names = lambda **kw: [n for _, n in links.select_hosts(RAW, JSON, '*', skip_tag='MONITORING_LITE', **kw)[0]]
        self.assertEqual(names(), ['Node 1', 'Node 2'])
        self.assertEqual(names(exclude={'Node 2'}), ['Node 1'])
        self.assertEqual(links.select_hosts(RAW, JSON, 'MONITORING')[0], [])       # с тегами всё как раньше


class ParseTest(unittest.TestCase):
    def test_url(self):
        self.assertEqual(setup.parse_url('panel.example.com/'), ('https://panel.example.com', {}))
        self.assertEqual(setup.parse_url('https://p.example/auth/login?abc=XyZ'),
                         ('https://p.example', {'Cookie': 'abc=XyZ'}))
        self.assertEqual(setup.parse_url('ftp://x')[0], '')

    def test_chats(self):
        got = setup.chats_from([
            {'my_chat_member': {'chat': {'id': -100, 'title': 'Группа'}, 'from': {'id': 7}}},
            {'message': {'chat': {'id': -100, 'title': 'Группа'}, 'from': {'id': 7},
                         'message_thread_id': 4, 'is_topic_message': True}},
            {'edited_message': {}}])
        self.assertEqual(got, {('-100', ''): ('Группа', 7), ('-100', '4'): ('Группа, тема 4', 7)})

    def test_ports_fix(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in (('ip_local_port_range', '20000 60999'), ('ip_local_reserved_ports', '8080')):
                with open(os.path.join(d, name), 'w') as f:
                    f.write(text)
            r = [(21000, 21999), (30000, 30999)]
            value = ports_fix(r, d)
            self.assertEqual(value, '8080,21000-21999,30000-30999')      # чужое закрепление не теряется
            with open(os.path.join(d, 'ip_local_reserved_ports'), 'w') as f:
                f.write(value)
            self.assertEqual(ports_fix(r, d), '')
            ports_check(d, r)


class ExamplesTest(unittest.TestCase):
    def test_examples(self):
        """Оба примера читаются, и ни в одном сами собой не включены необязательные проверки."""
        for name in ('config.example.toml', 'config.full.example.toml'):
            with open(os.path.join(ROOT, name), encoding='utf-8') as f:
                text = f.read()
            for key in ('bot_token', 'chat_id', 'api_token'):
                text = text.replace(f'\n{key} = ""', f'\n{key} = "x"')
            cfg = config.parse(tomllib.loads(text), env={})
            self.assertEqual(cfg.route_checks, [], name)
            self.assertFalse(cfg.rkn_enabled or cfg.gemini_enabled or cfg.node_exporter_port or cfg.bot or cfg.probes)


class WizardTest(unittest.TestCase):
    def setUp(self):
        Panel.denied = ()
        FakeApi.sent = []
        self.http = HTTPServer(('127.0.0.1', 0), Panel)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{self.http.server_port}'
        self.dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.dir.cleanup()

    def wizard(self, answers, passwords, argv=()):
        out, left = io.StringIO(), list(answers)
        with mock.patch('builtins.input', side_effect=left), \
                mock.patch.object(setup.getpass, 'getpass', side_effect=list(passwords)), \
                mock.patch.object(setup.bot, 'Api', FakeApi), \
                mock.patch.object(setup, 'LOCAL_PANEL', self.url), \
                mock.patch.object(setup, 'panel_answers', return_value=True), \
                contextlib.redirect_stdout(out):
            self.assertEqual(setup.run(argv, self.dir.name), 0)
        return out.getvalue()

    def read(self):
        with open(os.path.join(self.dir.name, 'config.toml'), 'rb') as f:
            return config.parse(tomllib.load(f), env={})

    def test_full_run(self):
        # название, адрес, [неверный токен → заново], адрес, пользователь, все хосты, чат, пришло, ноды
        out = self.wizard(['', '', '2', '', '', '', '', '', ''], ['bad', 'good', BOT])
        self.assertIn('токен не подошёл', out)
        self.assertIn('Хостов: 3', out)
        self.assertNotIn('good', out)
        cfg = self.read()
        p = cfg.panels[0]
        self.assertEqual((p.api_url, p.api_token, p.host_tag, p.monitor_user), (self.url, 'good', '*', 'monitoring'))
        self.assertEqual((p.telegram.chat_id, cfg.bot.admins), ('555', {555}))
        self.assertEqual(cfg.route_checks, [])
        self.assertEqual(cfg.node_exporter_port, 0)
        for name in ('config.toml', '.env'):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dir.name, name)).st_mode), 0o600)
        with open(os.path.join(self.dir.name, '.env'), encoding='utf-8') as f:
            env = dict(x.strip().split('=', 1) for x in f if '=' in x)
        self.assertGreaterEqual(len(env['GRAFANA_ADMIN_PASSWORD']), 16)

        # вторая панель: первая и пароль Grafana остаются, прежний файл сохраняется рядом
        self.wizard(['Резерв', '', '', ''], ['good'], ['--add-panel'])
        cfg = self.read()
        self.assertEqual([(p.id, p.title, p.telegram.chat_id) for p in cfg.panels],
                         [('main', 'Основная', '555'), ('panel2', 'Резерв', '555')])
        self.assertEqual(len([x for x in os.listdir(self.dir.name) if x.startswith('config.toml.bak-')]), 1)

    def test_optional_right_missing(self):
        """Без необязательного права можно продолжить, и видно, чего не будет."""
        Panel.denied = ('/api/hosts',)
        out = self.wizard(['', '', '1', '', '', '', '', 'д'], ['good', BOT])
        self.assertIn('! Hosts: Get hosts: у токена нет этого права', out)
        self.assertEqual(self.read().node_exporter_port, 9100)

    def test_cancel_writes_nothing(self):
        with mock.patch('builtins.input', side_effect=EOFError), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                setup.run([], self.dir.name)
        self.assertEqual(os.listdir(self.dir.name), [])


if __name__ == '__main__':
    unittest.main()
