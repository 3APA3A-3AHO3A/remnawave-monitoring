"""Проверка из РФ (3.0): пробы проверяют хосты сами, сервер мониторинга — через вход и на ноду,
итог по хосту, связь с пробами по HTTPS (feed.py)."""
import base64
import json
import os
import ssl
import sys
import tempfile
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from test_rwmon import make_cfg, vless                     # noqa: E402

from rwmon import config, daily, exporter, feed, links, render     # noqa: E402

PROBES = [{'name': 'ru-1', 'url': 'https://7.7.7.1:9115', 'user': 'rwmon', 'password': 'p1'},
          {'name': 'ru-2', 'url': 'https://7.7.7.2:9115', 'user': 'rwmon', 'password': 'p2'}]


def hysteria(host, port):
    return {'tag': 'proxy', 'protocol': 'hysteria',
            'settings': {'address': host, 'port': port, 'version': 2},
            'streamSettings': {'network': 'hysteria', 'security': 'tls',
                               'tlsSettings': {'serverName': 'origin.example', 'alpn': ['h3']}}}


class Rw:
    """Панель: хост Relay 3 ведёт через прокладку 9.9.9.9:20009 на Edge 1 (5.5.5.5:443, TLS),
    Relay 1 — через CDN на inbound без шифрования (за nginx), PL — прямо на ноду."""
    class panel:
        id, title = 'main', 'Основная'

    def hosts(self):
        return [
            {'remark': 'Relay 3', 'nodes': ['n-edge1'], 'inbound': {'configProfileInboundUuid': 'ib-hy'}},
            {'remark': 'Relay 1', 'nodes': ['n-edge1'], 'inbound': {'configProfileInboundUuid': 'ib-xhttp'}},
            {'remark': 'PL', 'nodes': [{'uuid': 'n-pl'}], 'inbound': {'configProfileInboundUuid': 'ib-vless'}},
            {'remark': 'Relay 4', 'nodes': ['n-edge1'], 'inbound': {'configProfileInboundUuid': 'ib-pp'}},
        ]

    def nodes(self):
        return [{'uuid': 'n-edge1', 'address': '5.5.5.5'}, {'uuid': 'n-pl', 'address': '1.1.1.1'}]

    def config_profiles(self):
        return [{'uuid': 'p', 'name': 'CDN', 'inbounds': [
            {'uuid': 'ib-hy', 'port': 443, 'security': 'tls'},
            {'uuid': 'ib-xhttp', 'port': 4443, 'security': 'none'},
            {'uuid': 'ib-vless', 'port': 443, 'security': 'reality'},
            {'uuid': 'ib-pp', 'port': 8443, 'security': 'tls', 'rawInbound': {
                'streamSettings': {'network': 'ws', 'wsSettings': {'acceptProxyProtocol': True}}}}]}]


class RuTest(unittest.TestCase):
    def test_config(self):
        cfg = make_cfg(probe=PROBES)
        self.assertEqual([p.host for p in cfg.probes], ['7.7.7.1', '7.7.7.2'])
        self.assertEqual(cfg.ru_port, 9116)
        self.assertFalse(cfg.ru_legacy)
        self.assertTrue(make_cfg(ru={'via': ['РФ 1']}).ru_legacy)   # старый блок не ломает запуск
        self.assertEqual(make_cfg(checks={'ru_port': 9200}).ru_port, 9200)

    def test_node_targets(self):
        t = links.node_targets(Rw(), {'Relay 3', 'Relay 1', 'PL', 'Relay 4'}, {})
        # Relay 1 — inbound без шифрования (за nginx/CDN), напрямую не подключиться;
        # Relay 4 — inbound с PROXY protocol, принимает только прокладку
        self.assertEqual(t, {'Relay 3': ('5.5.5.5', 443), 'PL': ('1.1.1.1', 443)})

    def test_accepts_proxy_protocol(self):
        pp = links.accepts_proxy_protocol
        self.assertTrue(pp({'rawInbound': {'streamSettings': {'sockopt': {'acceptProxyProtocol': True}}}}))
        self.assertTrue(pp({'rawInbound': {'streamSettings': {'rawSettings': {'acceptProxyProtocol': True}}}}))
        self.assertFalse(pp({'rawInbound': {'streamSettings': {'wsSettings': {'acceptProxyProtocol': False}}}}))
        self.assertFalse(pp({'rawInbound': None}))
        self.assertFalse(pp({}))

    def test_node_targets_no_right(self):
        class NoRight(Rw):
            def hosts(self):
                raise RuntimeError('403')
        self.assertEqual(links.node_targets(NoRight(), {'Relay 3'}, {}), {})

    def test_panel_links_bypass(self):
        class Panel(Rw):
            def user_by_username(self, name):
                return {'shortUuid': 's'}

            def raw_subscription(self, short):
                meta = lambda r, t: {'finalRemark': r, 'metadata': {'remark': r, 'tags': t}}
                return {'resolvedProxyConfigs': [meta('Relay 3', ['MONITORING_LITE']), meta('PL', ['MONITORING'])]}

            def json_subscription(self, short):
                return [{'remarks': 'Relay 3', 'outbounds': [hysteria('9.9.9.9', 20009)]},
                        {'remarks': 'PL', 'outbounds': [vless('1.1.1.1')]}]
        p = make_cfg().panels[0]
        entries = {e['host']: e for e in links.panel_links(Panel(), p, bypass=True, state={})}
        # Relay 3 ведёт через прокладку — напрямую на Edge 1; PL и так ведёт на ноду
        self.assertEqual(links.server_of(entries['Relay 3']['direct']), ('5.5.5.5', 443))
        self.assertNotIn('direct', entries['PL'])
        self.assertNotIn('direct', {e['host']: e for e in links.panel_links(Panel(), p)}['Relay 3'])

    def test_set_server(self):
        self.assertEqual(links.server_of(links.set_server(hysteria('9.9.9.9', 20009), '5.5.5.5', 443)),
                         ('5.5.5.5', 443))
        self.assertEqual(links.server_of(links.set_server(vless('9.9.9.9'), '5.5.5.5', 8443)),
                         ('5.5.5.5', 8443))

    def refresh(self, cfg, d):
        """РФ 1/2 ведут на сами пробы, Relay 3 — через прокладку на Edge 1, PL — прямо на ноду."""
        cfg.links_file = os.path.join(d, 'monitor.txt')
        cfg.links_file_xray = os.path.join(d, 'monitor-xray.txt')
        entries = {'main': [
            {'outbound': vless('7.7.7.1'), 'host': 'РФ 1', 'lite': False, 'skip': [],
             'server_ip': '7.7.7.1', 'node_ip': '7.7.7.1'},
            {'outbound': vless('7.7.7.2'), 'host': 'РФ 2', 'lite': False, 'skip': [], 'server_ip': '7.7.7.2'},
            {'outbound': hysteria('9.9.9.9', 20009), 'host': 'Relay 3', 'lite': True, 'skip': [],
             'server_ip': '9.9.9.9', 'node_ip': '5.5.5.5', 'direct': hysteria('5.5.5.5', 443)},
            {'outbound': vless('1.1.1.1'), 'host': 'PL', 'lite': False, 'skip': [], 'server_ip': '1.1.1.1'},
        ], 'reserve': []}
        orig = links.panel_links
        links.panel_links = lambda rw, p, rc=(), **k: entries[p.id]
        try:
            links.refresh(cfg, {'main': None, 'reserve': None})
        finally:
            links.panel_links = orig

        def load(name):
            with open(os.path.join(d, name), encoding='utf-8') as f:
                return {c['remarks']: c for c in json.load(f)}
        return load

    def test_refresh(self):
        cfg = make_cfg(probe=PROBES)
        with tempfile.TemporaryDirectory() as d:
            load = self.refresh(cfg, d)
            ru, xray, entry = load('ru-hosts.json'), load('monitor-xray.txt'), load('monitor-entry.txt')
            self.assertFalse(os.path.exists(os.path.join(d, 'monitor-ruclient.txt')))
        # из РФ — как в подписке (Relay 3 через прокладку); МСК-ноды из РФ не проверяются
        self.assertEqual(sorted(ru), ['PL', 'Relay 3'])
        self.assertEqual(links.server_of(ru['Relay 3']['outbounds'][0]), ('9.9.9.9', 20009))
        self.assertEqual(len(ru['Relay 3']['outbounds']), 1)          # без посредников
        # с сервера мониторинга: «на ноду» — напрямую на Edge 1, «через вход» — только у Relay 3
        self.assertEqual(links.server_of(xray['Relay 3']['outbounds'][0]), ('5.5.5.5', 443))
        self.assertEqual(sorted(xray), ['PL', 'Relay 3', 'РФ 1', 'РФ 2'])
        self.assertEqual(list(entry), ['Relay 3'])
        self.assertEqual(links.server_of(entry['Relay 3']['outbounds'][0]), ('9.9.9.9', 20009))
        flags = {h['name']: (h['entry'], h['ru']) for h in links.HOSTS}
        self.assertEqual(flags, {'РФ 1': (False, False), 'РФ 2': (False, False),
                                 'Relay 3': (True, True), 'PL': (False, True)})
        lines = exporter.Lines()
        exporter.host_lines(links.HOSTS, lines, cfg.panels, state={})
        self.assertIn('host="Relay 3",name="Relay 3",lite="1",address="9.9.9.9:20009",owner="main",primary="1",'
                      'warp="0",psiphon="0",entry="1",ru="1"} 1', lines.text())

    def test_refresh_without_probes(self):
        cfg = make_cfg()
        with tempfile.TemporaryDirectory() as d:
            self.refresh(cfg, d)
            self.assertFalse(os.path.exists(os.path.join(d, 'ru-hosts.json')))
        self.assertFalse(any(h['ru'] for h in links.HOSTS))

    def test_host_state(self):
        relay, plain = {'entry': True}, {'entry': False}
        S = exporter
        self.assertEqual(S.host_state(relay, 1, 0, 0), S.OK)                  # из РФ работает — всё
        self.assertEqual(S.host_state(relay, 0, 1, 1), S.RU_BLOCKED)          # вход и нода живы
        self.assertEqual(S.host_state(relay, 0, 1, 0), S.ENTRY_DOWN)
        self.assertEqual(S.host_state(relay, 0, 1, 0, entry_seen=False), S.ENTRY_UNSEEN)
        self.assertEqual(S.host_state(relay, 0, 0, 0), S.NODE_DOWN)
        self.assertEqual(S.host_state(plain, 0, 1, 1), S.RU_BLOCKED)
        self.assertEqual(S.host_state(plain, None, 0, 0), S.NODE_DOWN)        # МСК-нода, проверка с сервера
        self.assertEqual(S.host_state(plain, None, 1, 1), S.OK)
        self.assertEqual(S.host_state(relay, None, 1, 0), S.ENTRY_DOWN)       # пробы молчат — по серверу
        self.assertEqual(S.host_state(relay, None, 1, 0, entry_seen=False), S.OK)
        self.assertEqual(S.host_state(relay, 0, None, None), S.RU_BLOCKED)    # с сервера данных нет

    def test_ru_and_state_lines(self):
        cfg = make_cfg(probe=PROBES)
        store = feed.Store()
        now = time.time()
        store.put('ru-1', {'Relay 3': {'status': 0, 'error_code': 2}, 'PL': {'status': 1, 'latency_ms': 80}},
                  now=now - 30)
        store.put('ru-2', {'Relay 3': {'status': 1}}, now=now - 600)         # давно молчит — не в счёт
        lines = exporter.Lines()
        fresh = exporter.ru_lines(cfg, store, lines, now=now)
        self.assertEqual(list(fresh), ['ru-1'])
        text = lines.text()
        self.assertIn('rwmon_ru_probe_up{probe="ru-1"} 1', text)
        self.assertIn('rwmon_ru_probe_up{probe="ru-2"} 0', text)
        self.assertIn('rwmon_ru_status{probe="ru-1",name="Relay 3"} 0', text)
        self.assertIn('rwmon_ru_latency_ms{probe="ru-1",name="PL"} 80', text)
        self.assertNotIn('probe="ru-2",name=', text)
        hosts = [{'name': 'Relay 3', 'entry': True, 'ru': True}, {'name': 'Relay 3', 'entry': True, 'ru': True},
                 {'name': 'PL', 'entry': False, 'ru': True}, {'name': 'РФ 1', 'entry': False, 'ru': False},
                 {'name': 'Новый', 'entry': False, 'ru': True}]
        nl = {('xray', 'Relay 3'): 1, ('entry', 'Relay 3'): 0, ('xray', 'PL'): 1, ('xray', 'РФ 1'): 0}
        lines = exporter.Lines()
        exporter.state_lines(hosts, fresh, nl, {'Relay 3'}, lines)
        text = lines.text()
        self.assertIn('rwmon_host_state{name="Relay 3"} 4', text)          # прокладку из-за границы не видно
        self.assertIn('rwmon_host_state{name="PL"} 0', text)
        self.assertIn('rwmon_host_state{name="РФ 1"} 3', text)
        self.assertNotIn('name="Новый"', text)                           # результатов ещё нет
        self.assertEqual(text.count('name="Relay 3"'), 1)                  # одна строка на имя

    def test_parse_metrics(self):
        text = (
            '# HELP xray_proxy_status x\n'
            'xray_proxy_status{address="9.9.9.9:20009",name="🇷🇺 Relay 3",protocol="hysteria",stable_id="a"} 0\n'
            'xray_proxy_status{name="🇷🇺 Relay 3",stable_id="b"} 1\n'           # две серии — берём лучшую
            'xray_proxy_latency_ms{name="Кав\\"ычки",stable_id="c"} 120\n'
            'xray_proxy_error_code{name="🇷🇺 Relay 3"} 2\n'
            f'xray_proxy_status{{name="{links.EMPTY_NAME}"}} 0\n'
            'go_goroutines 12\n')
        out = feed.parse_metrics(text)
        self.assertEqual(out['🇷🇺 Relay 3'], {'status': 1.0, 'error_code': 2.0})
        self.assertEqual(out['Кав"ычки'], {'latency_ms': 120.0})
        self.assertNotIn(links.EMPTY_NAME, out)

    def test_who(self):
        cfg = make_cfg(probe=PROBES)
        auth = lambda u, p: 'Basic ' + base64.b64encode(f'{u}:{p}'.encode()).decode()
        self.assertEqual(feed.who(cfg, auth('rwmon', 'p2')), 'ru-2')
        self.assertIsNone(feed.who(cfg, auth('rwmon', 'nope')))
        self.assertIsNone(feed.who(cfg, auth('other', 'p1')))
        self.assertIsNone(feed.who(cfg, 'Bearer x'))
        self.assertIsNone(feed.who(cfg, None))

    def test_feed_https(self):
        """Настоящий HTTPS: проба берёт список и присылает результаты; чужой пароль — 401."""
        cfg = make_cfg(probe=PROBES)
        with tempfile.TemporaryDirectory() as d:
            cfg.data_dir = d
            cfg.links_file = os.path.join(d, 'monitor.txt')
            links.write_if_changed(links.ru_file(cfg), links.dump([links.check_config('A', vless('1.1.1.1'))]))
            cfg.ru_port = 0                                   # свободный порт
            store = feed.Store()
            server = feed.start(cfg, store)
            port = server.server_address[1]
            self.assertTrue(feed.pin(feed.cert_paths(cfg)[0]).startswith('sha256//'))
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE

            def call(path, password, data=None):
                req = urllib.request.Request(f'https://127.0.0.1:{port}{path}', data=data, headers={
                    'Authorization': 'Basic ' + base64.b64encode(f'rwmon:{password}'.encode()).decode()})
                try:
                    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
                        return r.status, r.read()
                except urllib.error.HTTPError as e:
                    return e.code, b''
            try:
                status, body = call('/ru/hosts.json', 'p1')
                self.assertEqual(status, 200)
                self.assertEqual([c['remarks'] for c in json.loads(body)], ['A'])
                self.assertEqual(call('/ru/hosts.json', 'bad')[0], 401)
                self.assertEqual(call('/x', 'p1')[0], 404)
                status, _ = call('/ru/metrics', 'p2', b'xray_proxy_status{name="A"} 1\n')
                self.assertEqual(status, 204)
                data, seen = store.snapshot()
                self.assertEqual(data['ru-2'][1], {'A': {'status': 1.0}})
                self.assertIn('ru-1', seen)
            finally:
                server.shutdown()

    def test_render(self):
        cfg = make_cfg(probe=PROBES)
        self.assertEqual([c[0] for c in render.checkers(cfg)], ['xray', 'entry', 'warp', 'psiphon'])
        rules = {r['uid']: r for r in render.rules(cfg)['groups'][0]['rules']}
        expr = rules['rwmon-xray-down']['data'][0]['model']['expr']
        self.assertIn('rwmon_host_state', expr)
        self.assertEqual(rules['rwmon-xray-down']['title'], 'Хост не работает')
        self.assertIn('блокировка в РФ?', rules['rwmon-xray-down']['annotations']['reason'])
        self.assertIn('rwmon_ru_probe_up', rules['rwmon-probe-down']['data'][0]['model']['expr'])
        for gone in ('rwmon-ru-down', 'rwmon-probe-blocked'):
            self.assertNotIn(gone, rules)
        jobs = [j['job_name'] for j in render.prometheus(cfg)['scrape_configs']]
        self.assertIn('probe-ru-1-http', jobs)
        self.assertFalse(any(j.endswith('-tcp') for j in jobs))   # TCP-пробы убраны
        self.assertIn("PROXY_CHECK_METHOD='status'", render.checker_env(cfg, 'entry', 2121, 30000, cfg.url_xray))
        self.assertEqual(daily.check_names(cfg)['entry'], 'Через вход')
        self.assertNotIn('rwmon-probe-down', {r['uid'] for r in render.rules(make_cfg())['groups'][0]['rules']})


    def test_probe_cert(self):
        """С ca из install.sh Prometheus проверяет сертификат пробы, без ca — как раньше."""
        der = b'\x30\x82' + bytes(range(200))
        ca = base64.b64encode(der).decode()
        cfg = make_cfg(probe=[{**PROBES[0], 'ca': ca[:50] + '\n ' + ca[50:]}, PROBES[1]])
        p1, p2 = cfg.probes
        self.assertEqual(p1.ca, ca)                               # пробелы и переносы убраны
        self.assertTrue(p1.ca_pem.startswith('-----BEGIN CERTIFICATE-----\n'))
        self.assertEqual(base64.b64decode(''.join(p1.ca_pem.splitlines()[1:-1])), der)
        tls = {j['job_name']: j['tls_config'] for j in render.probe_jobs(cfg)}
        self.assertEqual(tls['probe-ru-1-http'], {'ca_file': '/etc/rwmon/prometheus/probe-ru-1.crt',
                                                  'server_name': 'rwmon-probe'})
        self.assertEqual(tls['probe-ru-2-http'], {'insecure_skip_verify': True})
        with tempfile.TemporaryDirectory() as d:
            old = render.OUT, render.SRC
            render.OUT, render.SRC = d, os.path.join(os.path.dirname(__file__), '..', '..')
            try:
                render.render(cfg)
            finally:
                render.OUT, render.SRC = old
            with open(os.path.join(d, 'prometheus', 'probe-ru-1.crt')) as f:
                self.assertEqual(f.read(), p1.ca_pem)
            self.assertFalse(os.path.exists(os.path.join(d, 'prometheus', 'probe-ru-2.crt')))
        for bad in ('не base64', base64.b64encode(b'text').decode()):
            with self.assertRaises(config.ConfigError, msg=bad):
                make_cfg(probe=[{**PROBES[0], 'ca': bad}])


if __name__ == '__main__':
    unittest.main()
