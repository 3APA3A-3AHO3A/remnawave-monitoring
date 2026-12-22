"""Ошибки, найденные независимой проверкой 22.12.2026: сайты, сертификаты, сканеры, входы, адреса нод."""
import http.server
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from test_rwmon import make_cfg                            # noqa: E402

from rwmon import clients, egress, exporter, links, render, rkn, scan, util      # noqa: E402


def site(url):
    return SimpleNamespace(name='S', url=url, any_status=False, keyword='')


class SiteTest(unittest.TestCase):
    def test_no_answer_is_code_zero(self):
        r = exporter.check_site(site('http://127.0.0.1:1/'), timeout=2)
        self.assertEqual((r['up'], r['code']), (0, 0))
        lines = exporter.Lines()
        exporter.site_lines([(site('http://127.0.0.1:1/'), r)], lines)
        self.assertIn('rwmon_site_status_code{site="S"} 0', lines.text())     # без неё правило молчит

    def test_untrusted_certificate_is_read(self):
        d = tempfile.mkdtemp()
        key, crt = f'{d}/k.pem', f'{d}/c.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', crt,
                        '-subj', '/CN=localhost', '-days', '3'],
                       check=True, capture_output=True)
        srv = http.server.HTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            r = exporter.check_site(site(f'https://127.0.0.1:{srv.server_port}/'), timeout=5)
        finally:
            srv.shutdown()
        self.assertEqual((r['up'], r['code']), (0, 0))          # истёкший не проходит проверку так же
        self.assertAlmostEqual(r['cert'], time.time() + 3 * 86400, delta=60)

    def test_certificate_date_stays_while_site_is_down(self):
        cfg = make_cfg()
        cfg.sites = [site('https://x.example/')]
        e = exporter.Exporter(cfg)
        answers = iter([{'up': 1, 'code': 200, 'seconds': 1, 'cert': 123.0},
                        {'up': 0, 'code': 0, 'seconds': 1, 'cert': None}, ValueError('crash')])

        class Stop(BaseException):
            pass

        def check(_):
            a = next(answers)
            if isinstance(a, Exception):
                raise a
            return a
        seen = []

        def sleep(_):
            seen.append(e.sites['S'][1])
            if len(seen) == 3:
                raise Stop
        with mock.patch.object(exporter, 'check_site', check), mock.patch.object(exporter.time, 'sleep', sleep):
            with self.assertRaises(Stop):
                e.site_loop()
        self.assertEqual([(r['up'], r['cert']) for r in seen], [(1, 123.0), (0, 123.0), (0, 123.0)])

    def test_rules(self):
        rules = {r['uid']: r['data'][0]['model']['expr'] for g in render.rules(make_cfg())['groups'] for r in g['rules']}
        self.assertIn('last_over_time(rwmon_site_cert_expiry_timestamp_seconds[1d])', rules['rwmon-site-cert'])


class ScanTest(unittest.TestCase):
    def test_failed_address_does_not_stop_the_circle(self):
        cfg = make_cfg()
        cfg.rkn_token, cfg.rkn_probe_interval = 't', 360
        tgts = [{'target': f'9.9.9.{i}', 'kind': 'node', 'name': str(i)} for i in (1, 2, 3)]
        data, asked = {}, []

        def probe(target):
            asked.append(target)
            raise OSError('ошибка адреса')
        with mock.patch.object(rkn, 'targets', lambda *a: tgts), mock.patch.object(scan, 'URGENT', {}):
            for _ in range(3):
                with self.assertRaises(OSError):
                    scan.step(cfg, {}, data, probe)
                time.sleep(0.01)
        self.assertEqual(asked, ['9.9.9.1', '9.9.9.2', '9.9.9.3'])

    def test_failed_urgent_address_waits(self):
        with mock.patch.object(scan, 'URGENT', {'9.9.9.1': 'A'}):
            self.assertEqual(scan.urgent_pick({})['target'], '9.9.9.1')
            self.assertIsNone(scan.urgent_pick({}, {'9.9.9.1': time.time()}))
            self.assertIsNotNone(scan.urgent_pick({}, {'9.9.9.1': time.time() - scan.RETRY - 1}))


class RknTest(unittest.TestCase):
    def test_failed_request_keeps_previous_block(self):
        cfg = make_cfg()
        cfg.data_dir = tempfile.mkdtemp()
        tgts = [{'target': '9.9.9.1', 'kind': 'node', 'name': 'A'}, {'target': '9.9.9.2', 'kind': 'node', 'name': 'B'}]
        bad = {'blocked': True, 'blocked_subnets': ['9.9.9.0/24']}

        def broken(target):
            if target == '9.9.9.1':
                raise OSError('timeout')
            return {}
        with mock.patch.object(rkn, 'targets', lambda *a: [dict(t) for t in tgts]), mock.patch.object(rkn, 'PAUSE', 0):
            rkn.run(cfg, {}, lambda t: bad if t == '9.9.9.1' else {})
            for _ in range(2):
                data = rkn.run(cfg, {}, broken)
        lines = exporter.Lines()
        exporter.rkn_lines(data, lines)
        rows = [x for x in lines.text().splitlines() if x.startswith('rwmon_rkn_blocked{')]
        self.assertEqual(sorted(x[-1] for x in rows), ['0', '1'])
        self.assertIn('9.9.9.0/24', next(x for x in rows if x.endswith('1')))

    def test_urgent_only_public_and_not_excluded(self):
        cfg = make_cfg()
        cfg.rkn_exclude = ['9.9.9.2', 'relay x']
        self.assertTrue(rkn.allowed(cfg, '9.9.9.1', 'A'))
        for ip, name in (('172.18.0.1', 'A'), ('9.9.9.2', 'A'), ('9.9.9.1', 'Relay X')):
            self.assertFalse(rkn.allowed(cfg, ip, name), (ip, name))


class EntryTest(unittest.TestCase):
    class Prom:
        def __init__(self, status, never):
            self.status, self.never, self.heavy = status, never, 0

        def query(self, expr, at=None):
            if 'max_over_time' in expr:
                self.heavy += 1
                return [({'name': n}, 0.0) for n in self.never]
            return [({'check': 'entry', 'name': n}, v) for n, v in self.status.items()]

    def test_never_seen_is_cached(self):
        p, state = self.Prom({'A': 0, 'B': 1}, ['A']), {}
        for _ in range(3):
            self.assertEqual(exporter.nl_results(p, state)[1], {'A'})
        self.assertEqual(p.heavy, 1)
        p.status['B'] = 0                                  # упал ещё один — спрашиваем сразу
        self.assertEqual(exporter.nl_results(p, state)[1], {'A'})
        self.assertEqual(p.heavy, 2)
        p.status['A'] = 1                                  # открылся, потом упал — уже сбой
        self.assertEqual(exporter.nl_results(p, state)[1], set())
        p.status['A'] = 0
        self.assertEqual(exporter.nl_results(p, state)[1], set())

    def test_failed_history_keeps_current_results(self):
        p, state = self.Prom({'A': 0}, ['A']), {}
        good = p.query

        def query(expr, at=None):
            if 'max_over_time' in expr:
                raise clients.ApiError('таймаут')
            return good(expr, at)
        p.query = query
        self.assertEqual(exporter.nl_results(p, state), ({('entry', 'A'): 0}, set()))


class NodeAddressTest(unittest.TestCase):
    panel = SimpleNamespace(id='main', title='Main', node_address={'Panel': '9.9.9.9'}, exclude_nodes=set())
    node = {'uuid': 'u1', 'name': 'Panel', 'address': '172.18.0.1'}

    def test_everywhere(self):
        self.assertEqual(util.node_ip(self.panel, self.node, {}), '9.9.9.9')
        self.assertEqual(util.node_ip(None, self.node, {}), '172.18.0.1')
        rw = SimpleNamespace(panel=self.panel, nodes=lambda: [self.node], config_profiles=lambda: [
            {'uuid': 'p', 'inbounds': [{'uuid': 'i', 'port': 443, 'security': 'reality'}]}], hosts=lambda: [
            {'remark': 'H', 'nodes': ['u1'], 'inbound': {'configProfileInboundUuid': 'i'}}])
        self.assertEqual(links.node_targets(rw, {'H'}, {}), {'H': ('9.9.9.9', 443)})
        cfg = make_cfg()
        cfg.panels = [self.panel]
        self.assertEqual(links.node_map(cfg, {'main': rw}, {})[0]['ip'], '9.9.9.9')
        with mock.patch.object(links, 'CLIENT_IPS', []), mock.patch.object(links, 'DOMAINS', []):
            self.assertIn('9.9.9.9', [t['target'] for t in rkn.targets(cfg, {'main': rw})])

    def test_bad_name_is_not_an_error(self):
        self.assertEqual(util.resolve_ip('a' * 70 + '.example', {}), '')
        self.assertEqual(util.resolve_ip('bad..name', {}), '')


class OpenTest(unittest.TestCase):
    def test_cut_answer_is_api_error(self):
        import http.client
        import urllib.request
        with mock.patch.object(urllib.request, 'urlopen', side_effect=http.client.IncompleteRead(b'')):
            with self.assertRaises(clients.ApiError):
                clients._open(urllib.request.Request('http://x.example/'), 1)


class LookupTest(unittest.TestCase):
    def test_one_base_is_not_enough(self):
        lookup = egress.Lookup(make_cfg())
        base = SimpleNamespace(get=lambda ip: {'country': {'iso_code': 'de'}, 'autonomous_system_number': 1})
        ready = {'country': base}
        with mock.patch.object(lookup, '_reader', ready.get):
            self.assertIsNone(lookup.get('1.1.1.1'))
            ready['asn'] = base
            self.assertEqual(lookup.get('1.1.1.1')[:2], ('DE', 1))


if __name__ == '__main__':
    unittest.main()
