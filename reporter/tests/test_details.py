"""«Подробнее» в боте: факты сканеров cheburcheck и разбор журнала blackbox с проб."""
import json
import os
import time
from types import SimpleNamespace

from rwmon import details, scan

# Журналы blackbox 0.30 (?debug=true), снятые на настоящем exporter; адреса — документационные
T0 = '2026-12-16T14:50:25.048Z'
Z = '0001-01-01T00:00:00.000Z'


def log(err, timings, dur='10.01', resolved='203.0.113.10', status=None):
    out = [f'time={T0} level=DEBUG source=handler.go:130 msg="Beginning probe" module=http_2xx target=https://a.example',
           f'time={T0} level=DEBUG source=utils.go:96 msg="Resolved target address" module=http_2xx '
           f'target=https://a.example target=a.example ip={resolved}']
    if status:
        out.append(f'time={T0} level=DEBUG source=http.go:607 msg="Received HTTP response" module=http_2xx '
                   f'target=https://a.example status_code={status}')
    if err:
        out.append(f'time={T0} level=ERROR source=http.go:602 msg="Error for HTTP request" module=http_2xx '
                   f'target=https://a.example err="Get \\"https://a.example\\": {err}"')
    t = dict(start=T0, dnsDone=T0, connectDone=T0, gotConn=Z, responseStart=Z, tlsStart=Z, tlsDone=Z, end=Z)
    t.update(timings)
    out.append(f'time={T0} level=DEBUG source=http.go:729 msg="Response timings for roundtrip" module=http_2xx '
               'target=https://a.example roundtrip=0 ' + ' '.join(f'{k}={v}' for k, v in t.items()))
    out.append(f'time={T0} level=ERROR source=handler.go:145 msg="Probe failed" module=http_2xx '
               f'target=https://a.example duration_seconds={dur}')
    return '\n'.join(out)


def test_parse_debug_layers():
    tls_drop = log('net/http: TLS handshake timeout', {'tlsStart': T0, 'tlsDone': T0})
    assert details.parse_debug(tls_drop) == ('DNS → 203.0.113.10; TCP ок; TLS — ClientHello отправлен, '
                                             'ServerHello нет: таймаут за 10.0 с')
    rst = log('read tcp 1.1.1.1:1->2.2.2.2:443: read: connection reset by peer', {'tlsStart': T0, 'tlsDone': T0},
              dur='0.05')
    assert 'TLS — ClientHello отправлен, ServerHello нет: сброс (RST) за 0.1 с' in details.parse_debug(rst)
    refused = log('dial tcp 2.2.2.2:443: connect: connection refused', {}, dur='0.01')
    assert details.parse_debug(refused).endswith('TCP — не соединилось: отказ (RST на SYN) за 0.0 с')
    syn = log('context deadline exceeded', {}, dur='15.0')
    assert 'TCP — не соединилось: таймаут за 15.0 с' in details.parse_debug(syn)
    http_silent = log('context deadline exceeded', {'gotConn': T0}, dur='15.0')
    assert details.parse_debug(http_silent).endswith('TCP ок; HTTP — запрос отправлен, ответа нет: таймаут за 15.0 с')
    code = log('', {'gotConn': T0, 'tlsStart': T0, 'tlsDone': T0, 'responseStart': T0, 'end': T0}, status='502')
    code = code.replace('level=ERROR source=handler.go:145', 'level=ERROR source=http.go:619 msg="Invalid HTTP '
                        'response status code, wanted 2xx" status_code=502\ntime=x level=ERROR source=handler.go:145')
    assert details.parse_debug(code).startswith('DNS → 203.0.113.10; TCP ок; TLS ок; HTTP 502')
    dns = ('level=ERROR source=http.go:413 msg="Error resolving address" module=http_2xx target=https://a.example '
           'err="lookup a.example on 203.0.113.53:53: no such host"')
    assert details.parse_debug(dns).startswith('DNS — не резолвится')


def test_scanner_facts_per_layer():
    ip = scan.facts({'verdicts': ['tspu_block'], 'dpi_hop': 5, 'target_hop': None})
    assert ip == ['TCP :443 — на SYN нет ответа (таймаут), узел DPI на 5-м хопе']
    dom = scan.facts({'verdicts': ['sni_block', 'dns_spoofing'],
                      'host_results': [{'host': 'Whitelist', 'probe_evidence': {'type': 'ClientHello'}},
                                       {'host': 'Whitelist', 'probe_evidence': {'type': 'ClientHello'}},
                                       {'host': 'Whitelist', 'probe_evidence': {'type': 'Good'}},
                                       {'host': 'Blacklist', 'probe_evidence': {'type': 'DataTimeout', 'bytes': 1}}],
                      'dns': {'spoofing_detected': True, 'observations': [
                          {'provider': 'ISP', 'protocol': 'Udp', 'suspected_spoofing': True,
                           'outcome': {'type': 'Answer', 'addresses': ['198.51.100.1']}},
                          {'provider': 'Google', 'protocol': 'Doh', 'suspected_spoofing': False,
                           'outcome': {'type': 'Answer', 'addresses': ['203.0.113.10']}}]}})
    assert dom[0] == 'TLS — ClientHello с этим SNI без ответа или сброшен: 2 из 3 контрольных серверов'
    assert dom[1] == 'DNS — подменённый ответ у 1 из 2 запросов: ISP/Udp → 198.51.100.1'
    assert scan.facts({'verdicts': ['ok']}) == []


def cfg(tmp_path, **kw):
    return SimpleNamespace(data_dir=str(tmp_path), sites=[], probes=[], **kw)


def test_rkn_scan_rows_since_and_facts(tmp_path):
    raw = {'online': 3, 'results': [
        {'provider': 'Rostelecom', 'region': 'Москва', 'asn': 'AS12389', 'verdicts': ['tspu_block'],
         'facts': ['TCP :443 — на SYN нет ответа (таймаут), узел DPI на 5-м хопе']},
        {'provider': 'PskovLine', 'region': '', 'verdicts': ['tspu_block'], 'facts': []},
        {'provider': 'MTS', 'region': '', 'verdicts': ['ok'], 'facts': []}]}
    s = scan.summarize(raw)
    assert [x['who'] for x in s['scanners']] == ['PskovLine', 'Rostelecom (Москва)']
    first = dict(s, ts=1000, since=scan.since(None, s, 1000))
    later = scan.since(first, s, 5000)
    assert later == {'PskovLine': 1000, 'Rostelecom (Москва)': 1000}      # время первого измерения с блоком
    os.makedirs(tmp_path / 'rkn')
    item = dict(s, name='Canada', kind='node', ts=time.time(), since=later)
    (tmp_path / 'rkn' / 'scan.json').write_text(json.dumps({'items': {'203.0.113.7': item}}))
    rows = dict(details.rkn_scan_rows(cfg(tmp_path), '203.0.113.7'))
    assert rows['Видят блок'] == '2 из 3'
    assert rows['Открывают'] == '1'
    assert rows['Rostelecom (Москва) · AS12389'].startswith('TCP :443 — на SYN нет ответа')
    assert 'с <tg-time unix="1000"' in rows['Rostelecom (Москва) · AS12389']
    assert rows['PskovLine'].startswith('ТСПУ')                          # фактов нет — хотя бы вердикт
    assert rows['Списки РКН'] == 'не проверялся'


def test_site_rows_from_probes(tmp_path):
    site = SimpleNamespace(name='Подписка', url='https://sub.example/SeCrEtPaTh123', any_status=False)
    probes = [SimpleNamespace(name='msk-1'), SimpleNamespace(name='msk-2')]
    c = cfg(tmp_path)
    c.sites, c.probes = [site], probes

    def fetch(p, s):
        if p.name == 'msk-2':
            raise TimeoutError('timed out')
        return log('net/http: TLS handshake timeout', {'tlsStart': T0, 'tlsDone': T0})
    rows = dict(details.site_ru_rows(c, 'Подписка', fetch=fetch))
    assert rows['Адрес'] == 'sub.example'                                 # без секретного пути
    assert 'ClientHello отправлен, ServerHello нет' in rows['Проба msk-1']
    assert rows['Проба msk-2'].startswith('проба не ответила: TimeoutError')
    assert 'SeCrEt' not in json.dumps(rows)
