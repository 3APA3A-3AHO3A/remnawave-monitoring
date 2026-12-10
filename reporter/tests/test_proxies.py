"""3.5: выходы и прокси — удалённые SOCKS/HTTP из профилей, выходы нод (rwmon-egress), новые алерты."""
import json
import os
import socket
import socketserver
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from test_rwmon import FakePanel, make_cfg                  # noqa: E402

from rwmon import alertfmt, exporter, proxies, render       # noqa: E402

PASSWORD = 's3cret-pass'


class FakeSocks(socketserver.BaseRequestHandler):
    """SOCKS5 с логином: CONNECT куда угодно, в ответ — HTTP 200 с IP выхода."""

    def handle(self):
        s = self.request
        ver, n = s.recv(2)
        methods = s.recv(n)
        if 2 not in methods:
            s.sendall(b'\x05\xff')
            return
        s.sendall(b'\x05\x02')
        s.recv(1)
        u = s.recv(s.recv(1)[0])
        p = s.recv(s.recv(1)[0])
        if (u, p) != (b'user', PASSWORD.encode()):
            s.sendall(b'\x01\x01')
            return
        s.sendall(b'\x01\x00')
        head = s.recv(4)
        s.recv(s.recv(1)[0] if head[3] == 3 else 4)
        s.recv(2)
        s.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        data = b''
        while b'\r\n\r\n' not in data:
            data += s.recv(1024)
        s.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n7.7.8.23\n')


class Server:
    def __enter__(self):
        socketserver.TCPServer.allow_reuse_address = True
        self.srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), FakeSocks)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self.srv.server_address[1]

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


class CheckTest(unittest.TestCase):
    def test_socks_ok(self):
        with Server() as port:
            r = proxies.check_one('socks', '127.0.0.1', port, 'user', PASSWORD, timeout=3)
        self.assertEqual(r['up'], 1)
        self.assertEqual(r['ip'], '7.7.8.23')

    def test_socks_bad_password(self):
        with Server() as port:
            r = proxies.check_one('socks', '127.0.0.1', port, 'user', 'wrong', timeout=3)
        self.assertEqual((r['up'], r['code']), (0, proxies.AUTH))

    def test_refused(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        r = proxies.check_one('socks', '127.0.0.1', port, 'user', PASSWORD, timeout=3)
        self.assertEqual((r['up'], r['code']), (0, proxies.REFUSED))


COMPUTED = {'outbounds': [
    {'tag': 'DIRECT', 'protocol': 'freedom'},
    {'tag': 'warpcli', 'protocol': 'socks', 'settings': {'servers': [{'address': '127.0.0.1', 'port': 6000}]}},
    {'tag': 'psiphon-out', 'protocol': 'socks', 'settings': {'servers': [{'address': '172.17.0.1', 'port': 1080}]}},
    {'tag': 'proxy-us', 'protocol': 'socks', 'settings': {'servers': [
        {'address': '7.7.8.23', 'port': 50101, 'users': [{'user': 'user', 'pass': PASSWORD}]}]}},
    {'tag': 'proxy-eu', 'protocol': 'socks',
     'settings': {'address': '7.7.8.161', 'port': 50101, 'user': 'user', 'pass': PASSWORD}},
]}


class ProfilePanel(FakePanel):
    def config_profiles(self):
        return [{'uuid': 'p1', 'name': 'Default EU', 'nodes': [{'uuid': 'n1'}]},
                {'uuid': 'p2', 'name': 'Empty', 'nodes': []}]

    def computed_config(self, uuid):
        assert uuid == 'p1', 'профиль без нод не запрашивается'
        return COMPUTED


class DiscoverTest(unittest.TestCase):
    def test_from_config_remote_only(self):
        found = proxies.from_config(COMPUTED)
        self.assertEqual([(t, h) for t, _, h, *_ in found],
                         [('proxy-us', '7.7.8.23'), ('proxy-eu', '7.7.8.161')])

    def test_discover_dedup_and_exclude(self):
        cfg = make_cfg(proxies={'exclude': ['proxy-eu']})
        clients = {p.id: ProfilePanel() for p in cfg.panels}
        found = proxies.discover(cfg, clients)
        self.assertEqual([k[1] for k in found], ['7.7.8.23'])
        info = found[('socks', '7.7.8.23', 50101, 'user')]
        self.assertEqual(info['tags'], {'proxy-us'})

    def test_lines_without_password(self):
        cfg = make_cfg()
        c = proxies.Checker(cfg, {})
        c.results = {('socks', '7.7.8.23', 50101, 'user'): (
            {'tags': {'proxy-us'}, 'panels': {'Основная'}, 'profiles': {'EU'}, 'password': PASSWORD},
            {'up': 0, 'code': proxies.TIMEOUT_ERR})}
        lines = exporter.Lines()
        c.lines(lines)
        text = lines.text()
        self.assertIn('rwmon_proxy_up{tag="proxy-us",server="7.7.8.23:50101"', text)
        self.assertNotIn(PASSWORD, text)
        self.assertNotIn('user', text.replace('rwmon', ''))


class RulesTest(unittest.TestCase):
    def uids(self, cfg):
        return {r['uid']: r for r in render.rules(cfg)['groups'][0]['rules']}

    def test_node_rules_need_node_exporter(self):
        self.assertNotIn('rwmon-egress-down', self.uids(make_cfg()))
        r = self.uids(make_cfg(node_exporter={'port': 9100}))
        for uid in ('rwmon-node-exporter-down', 'rwmon-egress-down', 'rwmon-egress-not-warp'):
            self.assertIn(uid, r)
        self.assertIn('up{job="node"} == 0', r['rwmon-node-exporter-down']['data'][0]['model']['expr'])

    def test_proxy_rule_can_be_disabled(self):
        self.assertIn('rwmon-proxy-down', self.uids(make_cfg()))
        self.assertNotIn('rwmon-proxy-down', self.uids(make_cfg(proxies={'enabled': False})))

    def test_overload_thresholds(self):
        r = self.uids(make_cfg(alerts={'node_load': 1.5, 'node_overload_minutes': 30}))['rwmon-node-overload']
        self.assertIn('[30m]) > 1.5', r['data'][0]['model']['expr'])
        # окно усреднения и ожидание не складываются: алерт через ~30 минут, а не через 60
        self.assertEqual(r['for'], '2m')

    def test_early_node_alerts(self):
        r = self.uids(make_cfg(node_exporter={'port': 9100},
                               alerts={'node_mem_available_min': 0.2, 'xray_rss_growth_mb': 300,
                                       'tcp_spike_min': 8000, 'tcp_spike_ratio': 3}))
        low = r['rwmon-node-memory-low']
        self.assertIn('node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) < 0.2', low['data'][0]['model']['expr'])
        self.assertEqual(low['for'], '2m')
        self.assertEqual(low['labels']['severity'], 'critical')
        fall = r['rwmon-node-memory-falling']['data'][0]['model']['expr']
        self.assertIn('predict_linear(node_memory_MemAvailable_bytes[15m], 1800)', fall)
        self.assertIn('delta(rwmon_xray_rss_bytes[15m])) > 300 * 1048576', fall)
        tcp = r['rwmon-node-tcp-spike']['data'][0]['model']['expr']
        self.assertIn('[5m])) > 8000', tcp)
        self.assertIn('> 3 * max by (panel, node_uuid) (quantile_over_time(0.95', tcp)
        self.assertIn('node_nf_conntrack_entries_limit) > 0.8', tcp)
        self.assertIn('increase(node_vmstat_oom_kill[10m])', r['rwmon-node-oom']['data'][0]['model']['expr'])
        for uid in ('rwmon-node-memory-low', 'rwmon-node-memory-falling', 'rwmon-node-oom', 'rwmon-node-tcp-spike',
                    'rwmon-xray-restarts'):
            self.assertEqual(alertfmt.category(uid), 'nodes')
            self.assertNotIn('{{print', json.dumps(r[uid], ensure_ascii=False))

    def test_xray_restarts_without_node_exporter(self):
        r = self.uids(make_cfg())
        self.assertNotIn('rwmon-node-memory-low', r)
        expr = r['rwmon-xray-restarts']['data'][0]['model']['expr']
        self.assertNotIn('[30m]) >= 2', expr)          # плановые перезапуски панелью не алертят
        self.assertIn('rwmon_node_memory_used_ratio[15m]) > 0.9', expr)
        ne = self.uids(make_cfg(node_exporter={'port': 9100}))['rwmon-xray-restarts']['data'][0]['model']['expr']
        self.assertIn('increase(node_vmstat_oom_kill[15m])', ne)
        self.assertIn('[15m:1m])) < 0.15', ne)
        self.assertEqual(r['rwmon-xray-restarts']['for'], '0s')

    def test_early_metrics_kept(self):
        job = {j['job_name']: j for j in render.prometheus(make_cfg(node_exporter={'port': 9100}))['scrape_configs']}
        keep = job['node']['metric_relabel_configs'][0]['regex']
        for name in ('node_sockstat_TCP_inuse', 'node_netstat_Tcp_CurrEstab', 'node_vmstat_oom_kill',
                     'rwmon_xray_rss_bytes', 'rwmon_xray_start_time_seconds'):
            self.assertRegex(name, f'^(?:{keep})$')

    def test_egress_metrics_kept(self):
        job = {j['job_name']: j for j in render.prometheus(make_cfg(node_exporter={'port': 9100}))['scrape_configs']}
        keep = job['node']['metric_relabel_configs'][0]['regex']
        for name in ('rwmon_egress_up', 'rwmon_egress_exit_info', 'rwmon_egress_timestamp_seconds'):
            self.assertRegex(name, f'^(?:{keep})$')

    def test_categories(self):
        for uid in ('rwmon-egress-down', 'rwmon-egress-not-warp', 'rwmon-proxy-down'):
            self.assertEqual(alertfmt.category(uid), 'proxies')
        self.assertEqual(alertfmt.target({'node_name': 'fx-pl1', 'egress': 'psiphon'}, False),
                         'fx-pl1 · выход psiphon')


if __name__ == '__main__':
    unittest.main()
