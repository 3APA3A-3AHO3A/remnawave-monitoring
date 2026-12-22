"""3.10: Gemini через хосты — разбор ответа, повторы, алерты."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from test_rwmon import make_cfg                                      # noqa: E402

from rwmon import alertfmt, config, exporter, gemini, render         # noqa: E402

PAGE = '<script>{"cfb2h":"boq_1","FdrFJe":"-42"}</script>'
REFUSAL = r'[["er",null,null,null,null,[8,null,[["type.googleapis.com/x.BardErrorInfo",[1060,null,"x"]]]]]]'
ANSWER = r'[["wrb.fr",null,"[null,[\"Los Angeles, CA, USA\",\"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS\"]]"]]'


def fake(page=(200, '', PAGE), answer=(200, '', ANSWER), seen=None):
    def send(port, method, path, jar, body=None, headers=None, timeout=0, enough=None):
        if seen is not None:
            seen.append((method, path, body))
        r = page if method == 'GET' else answer
        if isinstance(r, Exception):
            raise r
        return r
    return send


class AskTest(unittest.TestCase):
    def test_answer(self):
        seen = []
        self.assertEqual(gemini.ask(1, fake(seen=seen)), (gemini.OK, 'Los Angeles, CA, USA'))
        self.assertEqual([m for m, _, _ in seen], ['GET', 'POST'])
        self.assertIn('bl=boq_1&f.sid=-42', seen[1][1])

    def test_refused_even_with_place(self):
        self.assertEqual(gemini.ask(1, fake(answer=(200, '', REFUSAL)))[0], gemini.REFUSED)
        self.assertEqual(gemini.ask(1, fake(answer=(200, '', ANSWER + REFUSAL)))[0], gemini.REFUSED)

    def test_other(self):
        sorry = (302, 'https://www.google.com/sorry/index?continue=x', '')
        self.assertEqual(gemini.ask(1, fake(page=sorry))[0], gemini.CAPTCHA)
        # капча только на анонимное сообщение клиентов с аккаунтом может не касаться
        self.assertEqual(gemini.ask(1, fake(answer=sorry))[0], gemini.UNKNOWN)
        self.assertEqual(gemini.ask(1, fake(page=(200, '', '<html>')))[0], gemini.UNKNOWN)
        self.assertEqual(gemini.ask(1, fake(page=(503, '', '')))[0], gemini.NO_ANSWER)
        self.assertEqual(gemini.ask(1, fake(answer=TimeoutError()))[0], gemini.NO_ANSWER)


class AdvanceTest(unittest.TestCase):
    def run_codes(self, *codes):
        s, out = None, []
        for c in codes:
            s = gemini.advance(s, c, '', 1000, 1800)
            out.append(s['fail'])
        return out, s

    def test_two_refusals(self):
        out, s = self.run_codes(1, 1, 0)
        self.assertEqual(out, [0, 1, 0])

    def test_three_failures(self):
        self.assertEqual(self.run_codes(3, 3, 3)[0], [0, 0, 3])
        self.assertEqual(self.run_codes(3, 0, 3, 3)[0], [0, 0, 0, 0])

    def test_unknown_keeps_alert(self):
        s = gemini.advance({'fail': 1, 'refused': 2, 'failed': 2}, gemini.UNKNOWN, '', 1000, 1800)
        self.assertEqual((s['fail'], s['code']), (1, gemini.UNKNOWN))

    def test_recheck_soon_until_confirmed(self):
        self.assertEqual(self.run_codes(1)[1]['next'], 1000 + gemini.RECHECK)
        self.assertEqual(self.run_codes(1, 1)[1]['next'], 1000 + 1800)


class CheckerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = make_cfg(gemini={'exclude': ['C']})
        self.cfg.data_dir = tmp.name
        self.found = {'A': (21000, True, 'a'), 'B': (21001, False, 'b'), 'C': (21002, True, 'c')}

    def checker(self, code, hosts=None):
        return gemini.Checker(self.cfg, hosts=hosts or (lambda: dict(self.found)), ask=lambda port: (code, ''))

    def test_skips_down_and_excluded(self):
        c = self.checker(gemini.REFUSED)
        self.assertTrue(c.run_once())
        self.assertEqual(list(c.state), ['A'])
        self.assertFalse(c.run_once())                     # следующая проверка — через 5 минут

    def test_state_survives_restart(self):
        self.checker(gemini.REFUSED).run_once()
        c = self.checker(gemini.REFUSED)
        self.assertEqual(c.state['A']['refused'], 1)
        c.state['A']['next'] = 0
        c.run_once()
        lines = exporter.Lines()
        c.lines(lines)
        self.assertIn('rwmon_gemini_fail{name="A"} 1', lines.text())

    def test_port_moved_during_check(self):
        lists = [dict(self.found), {'A': (21005, True, 'a')}]
        c = self.checker(gemini.REFUSED, hosts=lambda: lists.pop(0))
        c.run_once()
        self.assertEqual(c.state, {})

    def test_removed_host_forgotten_but_empty_list_ignored(self):
        c = self.checker(gemini.OK)
        c.run_once()
        self.found.clear()
        c.run_once()
        self.assertIn('A', c.state)
        self.found['B'] = (21000, False, 'b')
        c.run_once()
        self.assertNotIn('A', c.state)


class ConfigTest(unittest.TestCase):
    def rules(self, cfg):
        return {r['uid']: r for r in render.rules(cfg)['groups'][0]['rules']}

    def test_off_by_default(self):
        self.assertFalse(make_cfg().gemini_enabled)
        self.assertNotIn('rwmon-gemini-down', self.rules(make_cfg()))

    def test_on(self):
        cfg = make_cfg(gemini={})
        self.assertEqual((cfg.gemini_enabled, cfg.gemini_interval), (True, 1800))
        rule = self.rules(cfg)['rwmon-gemini-down']
        self.assertIn('rwmon_gemini_fail', rule['data'][0]['model']['expr'])
        self.assertIn('1060', rule['annotations']['reason'])
        self.assertEqual(alertfmt.category('rwmon-gemini-down'), 'proxies')
        self.assertFalse(make_cfg(gemini={'enabled': False}).gemini_enabled)
        with self.assertRaises(config.ConfigError):
            make_cfg(gemini={'interval_minutes': 5})

    def test_dashboard(self):
        with mock.patch.object(render, 'SRC', os.path.join(os.path.dirname(__file__), '..', '..')):
            self.assertIn('Gemini через хосты', str(render.dashboard(make_cfg(gemini={}))))
            self.assertNotIn('Gemini через хосты', str(render.dashboard(make_cfg())))


if __name__ == '__main__':
    unittest.main()
