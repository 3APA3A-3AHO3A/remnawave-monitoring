"""Бот мониторинга: алерты с кнопками, тишина, /status, /mutes, /settings.

Grafana отдаёт алерты сюда (webhook на reporter), бот рассылает их во все чаты
панелей. Кнопки и команды бот получает через getUpdates — поэтому бот нужен свой:
если того же бота слушает кто-то ещё (IP Limiter, другой сервис), они отнимают
друг у друга нажатия.

Тишина и настройки хранятся у reporter (data_dir/bot.json), а не в Grafana: так
не нужен пароль Grafana, и смена пароля ничего не ломает. Заглушенный сбой просто
не попадает в чат; Grafana продолжает его видеть.
"""
import json
import re
import secrets
import threading
import time
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from . import alertfmt as F, details
from .clients import USER_AGENT, ApiError, Prometheus, _open
from .util import esc, log, read_json, write_json

FOREVER = 0
MAX_PICK = 10              # кнопок «отключить один адрес» на сообщение
MUTE_PRESETS = (60, 360, 1440)
REPEAT_PRESETS = (30, 60, 180, 360)
QUIET_PRESETS = {'': 'нет', '23-08': '23–08', '00-09': '00–09', '22-07': '22–07'}
KEEP_MESSAGES = 3 * 86400          # сколько помнить отправленные алерты (для кнопок)
COMMANDS = [('status', 'Что сейчас с серверами'), ('mutes', 'Что заглушено'),
            ('settings', 'Настройки уведомлений'), ('work', 'Режим работ: алерты без звука на 1 час')]
WORK_MINUTES = 60                  # режим работ — на час, продлевается кнопкой
KEEP_WORK = 7 * 86400              # сколько помнить окна работ (для сводки)
RESEND_EVERY = 30                  # Telegram недоступен — пробуем снова через столько секунд,
RESEND_MAX = 300                   # дальше реже, но не реже этого
MAX_TRIES = 10                     # столько раз, если неясно, не дошло ли сообщение (защита от повторов в чате)
LATE = 180                         # опоздало больше — помечаем в сообщении
RESTART_UID = 'rwmon-panel-restart'


def refused(e):
    """Telegram ответил, что в этот чат сообщение не попадёт (чата нет, бота убрали, текст
    не подошёл): повторять бесполезно. Остальное — временное."""
    return isinstance(e, ApiError) and any(f'HTTP {c}:' in str(e) for c in (400, 403, 404))


def offline(e):
    """Сообщение точно не дошло, и дело не в нём: нет связи, лимит, сбой Telegram, токен."""
    text = str(e)
    return isinstance(e, ApiError) and ('urlopen error' in text or bool(re.search(r'HTTP (401|429|5\d\d):', text)))


def _mute_label(minutes):
    return {60: '1 ч', 360: '6 ч', 1440: '24 ч'}.get(minutes, f'{minutes} мин')


def _repeat_label(minutes):
    return f'{minutes} мин' if minutes < 60 else f'{minutes // 60} ч'


class Api:
    """Bot API: rich-сообщение, а если его не приняли — обычный HTML с клавиатурой."""

    def __init__(self, token):
        self.base = f'https://api.telegram.org/bot{token}/'

    def call(self, method, params, timeout=30):
        req = urllib.request.Request(self.base + method, data=json.dumps(params).encode(),
                                     headers={'Content-Type': 'application/json', 'User-Agent': USER_AGENT})
        try:
            res = json.loads(_open(req, timeout))
        except ApiError as e:
            raise ApiError(str(e).replace(self.base, 'telegram/')) from None
        except ValueError:
            raise ApiError(f'telegram/{method} → нет ответа: пришёл не JSON') from None
        if not res.get('ok'):
            raise ApiError(f'Telegram {method}: {res.get("description")}')
        return res['result']

    def send(self, chat, topic, body, rows, silent=False):
        """Отправить; вернуть (message_id, режим). Режим нужен, чтобы потом так же править."""
        base = {'chat_id': chat}
        if topic:
            base['message_thread_id'] = int(topic)
        if silent:
            base['disable_notification'] = True
        try:
            r = self.call('sendRichMessage', {**base, 'rich_message': {
                'html': F.rich(body, rows), 'skip_entity_detection': True}})
            return r['message_id'], 'rich'
        except ApiError as e:
            if 'HTTP 4' not in str(e) and 'Telegram' not in str(e):
                raise
            log('bot', f'rich-сообщение не принято, отправляю обычным: {e}')
        p = {**base, 'text': F.plain(body), 'parse_mode': 'HTML', 'disable_web_page_preview': True}
        if rows:
            p['reply_markup'] = F.keyboard(rows)
        return self.call('sendMessage', p)['message_id'], 'plain'

    def edit(self, chat, msg_id, mode, body, rows):
        try:
            if mode == 'rich':
                self.call('editMessageText', {'chat_id': chat, 'message_id': msg_id, 'rich_message': {
                    'html': F.rich(body, rows), 'skip_entity_detection': True},
                    'reply_markup': {'inline_keyboard': []}})
            else:
                self.call('editMessageText', {'chat_id': chat, 'message_id': msg_id, 'text': F.plain(body),
                                              'parse_mode': 'HTML', 'disable_web_page_preview': True,
                                              'reply_markup': F.keyboard(rows)})
        except ApiError as e:
            if 'not modified' not in str(e):
                raise


class Bot:
    def __init__(self, cfg, prom=None):
        self.cfg = cfg
        self.api = Api(cfg.bot.token)
        self.prom = prom or Prometheus(cfg.prometheus_url)
        self.path = f'{cfg.data_dir}/bot.json'
        self.lock = threading.RLock()
        self.sending = threading.Lock()   # отправляет один поток: порядок сообщений
        self.wake = threading.Event()
        self.sender = None                # поток отправки; без него (в тестах) — сразу
        self.state = read_json(self.path, {})
        for k, v in (('settings', {}), ('mutes', []), ('msgs', {}), ('firing', {}), ('last', {}), ('work', []),
                     ('pending', [])):
            self.state.setdefault(k, v)
        self.username = ''
        self.rule_uid = self._rule_uids()

    def _rule_uids(self):
        """Название правила (alertname) → uid, чтобы узнать группу для /settings."""
        try:
            from .render import rules
            return {r['title']: r['uid'] for g in rules(self.cfg)['groups'] for r in g['rules']}
        except Exception as e:
            log('bot', f'список правил не собрался: {e}')
            return {}

    # ── состояние ──
    def save(self):
        with self.lock:
            now = time.time()
            self.state['mutes'] = [m for m in self.state['mutes'] if not m['until'] or m['until'] > now]
            self.state['msgs'] = {k: v for k, v in self.state['msgs'].items() if now - v['at'] < KEEP_MESSAGES}
            self.state['work'] = [w for w in self.state['work'] if now - w[1] < KEEP_WORK]
            self.state['pending'] = [p for p in self.state['pending'] if p['gid'] in self.state['msgs']]
            try:
                write_json(self.path, self.state)
            except OSError as e:          # диск полон — алерты всё равно должны уходить
                log('bot', f'состояние бота не записалось: {e}')

    @property
    def settings(self):
        s = self.state['settings']
        s.setdefault('off', [])
        s.setdefault('repeat', self.cfg.repeat_minutes)
        s.setdefault('quiet', '')
        s.setdefault('daily', True)
        return s

    def chats(self):
        seen, out = set(), []
        for t in self.cfg.chats():
            if (t.chat_id, t.topic_id) not in seen:
                seen.add((t.chat_id, t.topic_id))
                out.append((t.chat_id, t.topic_id))
        return out

    def quiet_now(self):
        q = self.settings['quiet']
        if not q:
            return False
        a, b = (int(x) for x in q.split('-'))
        h = datetime.now(ZoneInfo(self.cfg.bot.timezone)).hour
        return a <= h < b if a < b else (h >= a or h < b)

    # ── режим работ ──
    def work_until(self):
        """До какого времени идут работы (0 — не идут)."""
        now = time.time()
        return max((w[1] for w in self.state['work'] if w[0] <= now < w[1]), default=0)

    def work_start(self, minutes=WORK_MINUTES):
        now, until = time.time(), self.work_until()
        if until:                       # уже идут — продлеваем
            for w in self.state['work']:
                if w[1] == until:
                    w[1] = until + minutes * 60
        else:
            self.state['work'].append([now, now + minutes * 60])
        self.save()

    def work_stop(self):
        now = time.time()
        for w in self.state['work']:
            if w[0] <= now < w[1]:
                w[1] = now
        self.save()

    def work_body(self):
        until = self.work_until()
        if until:
            body = (f'<h4>🛠 Идут работы — до {F.tg_time(until, "t")}</h4>'
                    '<p>Алерты приходят без звука и с пометкой «работы», в сводке это время отмечено.</p>')
            rows = [[F.cb('+1 час', 'wk:more'), F.cb('Завершить работы', 'wk:end', 'success')]]
        else:
            body = ('<h4>Режим работ выключен</h4><p>Включите перед перезапусками и переустановками: '
                    'алерты на час станут тихими, а сбои в это время сводка отметит как работы.</p>')
            rows = [[F.cb('🛠 Начать работы на 1 час', 'wk:start')]]
        return body, rows

    # ── перезапуск панели при обновлении ──
    def panel_updates(self, alerts):
        """Для алертов «процесс панели перезапустился»: {panel: новая версия}, если версия панели
        сменилась за последние 40 минут — тогда это обновление, а не падение."""
        out = {}
        for a in alerts:
            pid = (a.get('labels') or {}).get('panel', '')
            if not pid or pid in out:
                continue
            try:
                seen = self.prom.query(f'count by (version) (count_over_time(rwmon_panel_info{{panel="{pid}"}}[40m]))')
                now_v = self.prom.query(f'max by (version) (rwmon_panel_info{{panel="{pid}"}})')
            except Exception:
                continue
            if len(seen) > 1 and now_v:
                out[pid] = now_v[0][0].get('version', '')
        return out

    # ── тишина ──
    def muted(self, alert):
        lb = alert.get('labels', {})
        now = time.time()
        for m in self.state['mutes']:
            if m['rule'] == lb.get('alertname') and (not m['until'] or m['until'] > now) \
                    and all(lb.get(k) == v for k, v in m['labels'].items()):
                return m
        return None

    def category_off(self, alert):
        uid = self.rule_uid.get(alert.get('labels', {}).get('alertname', ''), '')
        return F.category(uid) in self.settings['off']

    # ── алерты от Grafana ──
    def on_alert(self, payload):
        with self.lock:
            alerts = payload.get('alerts') or []
            for a in alerts:          # что сейчас горит — для /status
                fp = a.get('fingerprint') or json.dumps(a.get('labels'), sort_keys=True)
                if a.get('status') == 'firing':
                    self.state['firing'][fp] = {'labels': a.get('labels', {}), 'startsAt': a.get('startsAt'),
                                                'reason': (a.get('annotations') or {}).get('reason', '')}
                else:
                    self.state['firing'].pop(fp, None)
            alerts = [a for a in alerts if not self.muted(a) and not self.category_off(a)]
            firing = [a for a in alerts if a.get('status') == 'firing']
            resolved = [a for a in alerts if a.get('status') != 'firing']
            if not alerts:
                self.save()
                return
            key = payload.get('groupKey', '')
            fps = sorted(a.get('fingerprint', '') for a in firing)
            last = self.state['last'].get(key)
            if not resolved and last and last['fps'] == fps \
                    and time.time() - last['t'] < self.settings['repeat'] * 60 - 30:
                self.save()           # повтор того же самого — раньше, чем просили, не шлём
                return
            self.state['last'][key] = {'t': time.time(), 'fps': fps}
            gid = secrets.token_hex(4)
            msg = {'at': time.time(), 'firing': firing, 'resolved': resolved, 'copies': [],
                   'url': self._grafana_url(firing or resolved)}
            silent = self.quiet_now()
            if self.work_until():
                msg['work'] = True
                silent = True
            uids = {self.rule_uid.get((a.get('labels') or {}).get('alertname', ''), '') for a in firing or resolved}
            if not firing and uids == {RESTART_UID}:
                silent = True               # «работает без перезапусков» — справка, без звука
            if firing and uids == {RESTART_UID}:
                upd = self.panel_updates(firing)
                if len(upd) == len({(a.get('labels') or {}).get('panel') for a in firing}):
                    msg['updated'] = upd     # все перезапуски — обновления: сообщаем тихо
                    silent = True
            msg['silent'] = silent
            self.state['msgs'][gid] = msg
            self.state['pending'] += [{'gid': gid, 'chat': chat, 'topic': topic} for chat, topic in self.chats()]
            self.save()
        # Grafana ждёт ответа недолго, поэтому шлёт отдельный поток. Очередь на диске:
        # Telegram недоступен или reporter перезапустили — сообщение уйдёт позже.
        if self.sender:
            self.wake.set()
        else:
            self.flush()

    def flush(self):
        """Отправить всё из очереди. Чат, до которого не достучались, ждёт следующего раза,
        порядок сообщений в нём не меняется. Возвращает, осталось ли что-то."""
        with self.sending:
            stuck = set()
            while True:
                with self.lock:
                    p = next((p for p in self.state['pending'] if (p['chat'], p['topic']) not in stuck), None)
                    if p is None:
                        return bool(self.state['pending'])
                    msg = self.state['msgs'].get(p['gid'])
                    if msg is None:
                        self.state['pending'].remove(p)
                        continue
                    try:
                        body, rows = self.render_alert(p['gid'], time.time() - msg['at'] > LATE)
                    except Exception as e:      # одно сломанное сообщение не должно держать остальные
                        log('bot', f'сообщение не оформилось, отправляю коротко: {e!r}')
                        body, rows = self._short_alert(msg), []
                    silent = msg.get('silent', False) or (      # заглушили, пока сообщение ждало
                        bool(msg['firing']) and all(self.muted(a) for a in msg['firing']))
                try:
                    mid, mode = self.api.send(p['chat'], p['topic'], body, rows, silent)
                except Exception as e:
                    if not refused(e) and self._try_again(p, e):
                        log('bot', f'не отправилось в чат {p["chat"]}, повторю: {e}')
                        stuck.add((p['chat'], p['topic']))
                        continue
                    log('bot', f'чат {p["chat"]} не принял сообщение: {e}')
                else:
                    with self.lock:
                        msg['copies'].append([p['chat'], mid, mode])
                with self.lock:
                    if p in self.state['pending']:
                        self.state['pending'].remove(p)
                    self.save()

    @staticmethod
    def _short_alert(msg):
        names = {str((a.get('labels') or {}).get('alertname', '')) for a in msg['firing'] or msg['resolved']}
        return f'<p>{"🔴" if msg["firing"] else "🟢"} {esc(", ".join(sorted(names)))}</p>'

    @staticmethod
    def _try_again(p, e):
        """Повторять ли. Если Telegram мог сообщение принять (обрыв после отправки, странный ответ),
        число попыток ограничено: иначе в чат падали бы копии без конца."""
        if not offline(e) and time.time() - p.get('tried', 0) >= RESEND_EVERY - 5:   # внеочередные не считаем
            p['tried'] = time.time()
            p['tries'] = p.get('tries', 0) + 1
        return p.get('tries', 0) < MAX_TRIES

    def send_forever(self):
        left, pause = bool(self.state['pending']), RESEND_EVERY
        while True:
            if not left:
                self.wake.wait()
            self.wake.clear()
            try:
                left = self.flush()
            except Exception as e:
                log('bot', f'ошибка отправки: {e!r}')
                left = True
            if left:
                self.wake.wait(pause)
                pause = min(pause * 2, RESEND_MAX)
            else:
                pause = RESEND_EVERY

    def _grafana_url(self, alerts):
        url = (alerts[0].get('generatorURL') or '') if alerts else ''
        return url if url.startswith('https://') and '://localhost' not in url else ''

    def render_alert(self, gid, late=False):
        msg = self.state['msgs'][gid]
        if msg.get('updated'):
            titles = {p.id: p.title for p in self.cfg.panels}
            return ''.join(f'<p>🔄 Панель {esc(titles.get(pid, pid))} обновлена до {esc(v)} — перезапуск ожидаемый</p>'
                           for pid, v in msg['updated'].items()), []
        body = F.alert_body(msg['firing'], msg['resolved'], self.cfg.multi)
        if late:
            body = (f'<p>⏳ <i>Сообщение от {F.tg_time(msg["at"], "t")}: '
                    'раньше Telegram был недоступен</i></p>') + body
        if msg.get('work'):
            body = '<p>🛠 <i>Идут работы</i></p>' + body
        if not msg['firing']:
            return body, []
        mute = msg.get('mute')
        if mute and (not mute['until'] or mute['until'] > time.time()):
            body += F.muted_footer(mute['until'], mute['by'])
            rows = [[F.cb('🔔 Вернуть уведомления', f'u:{gid}', 'success'), F.cb('Подробнее', f'd:{gid}')]]
        else:
            rows = [[F.cb(f'🔕 {_mute_label(m)}', f'm:{gid}:{m}') for m in MUTE_PRESETS],
                    [F.cb('Отключить навсегда', f'm:{gid}:0', 'danger'), F.cb('Подробнее', f'd:{gid}')]]
            if len(msg['firing']) > 1:      # по кнопке на адрес: отключить навсегда только его
                btns = [F.cb(f'🔕 {name}', f'mo:{gid}:{i}') for i, name in enumerate(self._short_names(msg))]
                rows += [btns[i:i + 2] for i in range(0, len(btns), 2)]
        if msg.get('url'):
            rows.append([F.url_btn('Открыть в Grafana', msg['url'])])
        return body, rows

    def _refresh_copies(self, gid):
        body, rows = self.render_alert(gid)
        for chat, mid, mode in self.state['msgs'][gid]['copies']:
            try:
                self.api.edit(chat, mid, mode, body, rows)
            except Exception as e:
                log('bot', f'не удалось обновить сообщение в чате {chat}: {e}')

    def mute(self, gid, minutes, by):
        msg = self.state['msgs'].get(gid)
        if not msg or not msg['firing']:
            return 'Это сообщение уже не найти — заглушите из /status'
        until = FOREVER if minutes == FOREVER else time.time() + minutes * 60
        for a in msg['firing']:
            lb = a.get('labels', {})
            self.state['mutes'].append({'id': secrets.token_hex(3), 'gid': gid, 'rule': lb.get('alertname', ''),
                                        'labels': F.ident(lb), 'text': F.target(lb, self.cfg.multi),
                                        'until': until, 'by': by, 'at': time.time()})
        msg['mute'] = {'until': until, 'by': by}
        self._refresh_copies(gid)
        self.save()
        return 'Заглушено навсегда' if until == FOREVER else f'Заглушено на {_mute_label(minutes)}'

    def _short_names(self, msg):
        """Короткие имена адресов для кнопок: «Canada · 203.0.113.7» → «Canada». Если короткие
        совпали (один хост в двух панелях) — полное имя."""
        full = [F.target(a.get('labels', {}), self.cfg.multi) for a in msg['firing'][:MAX_PICK]]
        short = [f.split(' · ')[0] for f in full]
        return [(sh if short.count(sh) == 1 else f)[:40] for sh, f in zip(short, full)]

    def pick_body(self, gid):
        """Экран «какой адрес отключить»: по кнопке на каждый горящий адрес сообщения."""
        msg = self.state['msgs'].get(gid)
        if not msg or not msg['firing']:
            return '<p>Это сообщение уже не найти — заглушите из /status</p>', [[F.cb('← Назад', f'b:{gid}')]]
        rows = [[F.cb(f'🔕 {F.target(a.get("labels", {}), self.cfg.multi)}'[:60], f'mo:{gid}:{i}')]
                for i, a in enumerate(msg['firing'][:MAX_PICK])]
        rows.append([F.cb('← Назад', f'b:{gid}')])
        return '<p>Какой адрес отключить навсегда? Остальные продолжат приходить. Вернуть — /status.</p>', rows

    def mute_one(self, gid, idx, by):
        """Отключить навсегда один алерт из сообщения; остальные в нём продолжают приходить."""
        msg = self.state['msgs'].get(gid)
        if not msg or not 0 <= idx < len(msg['firing']):
            return 'Это сообщение уже не найти — заглушите из /status'
        lb = msg['firing'][idx].get('labels', {})
        text = F.target(lb, self.cfg.multi)
        self.state['mutes'].append({'id': secrets.token_hex(3), 'gid': '', 'rule': lb.get('alertname', ''),
                                    'labels': F.ident(lb), 'text': text, 'until': FOREVER, 'by': by,
                                    'at': time.time()})
        self.save()
        return f'Отключено навсегда: {text}'[:190]

    def unmute(self, gid=None, mute_id=None):
        """Вернуть уведомления: по сообщению, по одной записи или все (mute_id='all')."""
        drop = [m for m in self.state['mutes']
                if mute_id == 'all' or m['id'] == mute_id or (gid and m.get('gid') == gid)]
        self.state['mutes'] = [m for m in self.state['mutes'] if m not in drop]
        for g in {m.get('gid') for m in drop} | ({gid} if gid else set()):
            if g in self.state['msgs'] and not any(m.get('gid') == g for m in self.state['mutes']):
                self.state['msgs'][g].pop('mute', None)
                self._refresh_copies(g)
        self.save()
        return len(drop)

    # ── подробнее ──
    def details(self, gid):
        with self.lock:
            msg = json.loads(json.dumps(self.state['msgs'].get(gid)))   # копия: дальше без замка
        if not msg:
            return F.details_body([])
        now = datetime.now(timezone.utc)
        items = []
        for a in msg['firing'][:5]:
            lb, ann = a.get('labels', {}), a.get('annotations') or {}
            start = F.parse_time(a.get('startsAt'))
            rows = [('Правило', esc(lb.get('alertname', ''))),
                    ('Началось', F.tg_time(start, 'wDT') if start else ''),
                    ('Длится', F.duration((now - start).total_seconds()) if start else ''),
                    ('Причина', esc(ann.get('reason', ''))),
                    ('Панель', esc(lb.get('panel_title', ''))),
                    ('Адрес', esc(lb.get('address') or lb.get('ip') or lb.get('target') or ''))]
            rows += self._history(lb)
            # только факты: пояснение правила (description) — в Grafana, в карточке правила
            facts = details.rows(self.cfg, self.rule_uid.get(lb.get('alertname', ''), ''), lb)
            if any(k == 'Адрес' for k, _ in facts):
                rows = [r for r in rows if r[0] != 'Адрес']
            rows += facts
            items.append((F.target(lb, self.cfg.multi), rows))
        if len(msg['firing']) > 5:
            items.append((f'и ещё {len(msg["firing"]) - 5}', []))
        return F.details_body(items)

    def _history(self, lb):
        """Сколько за сутки не проходила проверка хоста — если это проверка хоста."""
        if not lb.get('name'):
            return []
        name = lb['name'].replace('\\', '\\\\').replace('"', '\\"')
        if lb.get('check'):              # проверка маршрута (WARP, Psiphon…)
            expr = f'sum_over_time((xray_proxy_status{{name="{name}",check="{lb["check"]}"}} == bool 0)[24h:1m])'
            title = 'Не проходила за 24 ч'
        else:                            # итог по хосту
            expr = f'sum_over_time((max by (name) (rwmon_host_state{{name="{name}"}}) > bool 0)[24h:1m])'
            title = 'Не работал за 24 ч'
        try:
            r = self.prom.query(expr)
        except Exception:
            return []
        return [(title, F.duration(r[0][1] * 60))] if r else []

    # ── /status ──
    def status_body(self):
        from .daily import check_names
        rows = []

        def q(expr):
            try:
                return {tuple(sorted(m.items())): v for m, v in self.prom.query(expr)}
            except Exception:
                return {}

        def by(expr, label):
            return {dict(k).get(label, ''): v for k, v in q(expr).items()}

        up = by('sum by (panel) (rwmon_node_connected)', 'panel')
        total = by('count by (panel) (rwmon_node_connected)', 'panel')
        for p in self.cfg.panels:
            if p.id in total:
                rows.append((f'{p.title} · ноды', up.get(p.id, 0), total[p.id]))
        good, known = by('count(rwmon_host_state == 0)', ''), by('count(rwmon_host_state)', '')
        if known:
            rows.append(('Хосты работают', good.get('', 0), known['']))
        ru_up, ru_all = by('count(rwmon_ru_probe_up == 1)', ''), by('count(rwmon_ru_probe_up)', '')
        if ru_all:
            rows.append(('Пробы из РФ на связи', ru_up.get('', 0), ru_all['']))
        names = check_names(self.cfg)
        ok = by('count by (check) (xray_proxy_status{name!="rwmon-empty"} == 1)', 'check')
        allc = by('count by (check) (xray_proxy_status{name!="rwmon-empty"})', 'check')
        for c, title in names.items():
            if c in allc:
                rows.append((f'Хосты · {title}', ok.get(c, 0), allc[c]))
        su, st = by('count(rwmon_site_up == 1)', ''), by('count(rwmon_site_up)', '')
        if st:
            rows.append(('Сайты', su.get('', 0), st['']))
        blocked = by('count(rwmon_rkn_blocked == 1)', '')
        checked = by('count(rwmon_rkn_blocked)', '')
        if checked:
            rows.append(('Без блокировок РКН', checked[''] - blocked.get('', 0), checked['']))
        firing = list(self.state['firing'].values())
        muted = sum(1 for a in firing if self.muted(a))
        lines = ''.join(f'<tr><td>{"🟢" if int(a) == int(b) else "🔴"} {esc(t)}</td>'
                        f'<td align="right">{int(a)} / {int(b)}</td></tr>' for t, a, b in rows)
        body = '<h4>Состояние сейчас</h4>'
        body += f'<table bordered compact>{lines}</table>' if lines else '<p>Prometheus не ответил.</p>'
        body += f'<p>Горит алертов: <b>{len(firing)}</b>' + (f', из них заглушено {muted}' if muted else '') + '</p>'
        body += f'<footer>Обновлено {F.tg_time(time.time(), "wDT")}</footer>'
        return body, [[F.cb('🔄 Обновить', 'st:r'), F.cb('Что горит', 'st:f')]]

    def firing_body(self):
        items = []
        for a in sorted(self.state['firing'].values(), key=lambda a: a.get('startsAt') or ''):
            lb = a['labels']
            mark = '🔕 ' if self.muted(a) else ''
            start = F.parse_time(a.get('startsAt'))
            items.append(f'<li>{mark}<b>{esc(F.target(lb, self.cfg.multi))}</b> — {esc(lb.get("alertname", ""))}'
                         + (f', с {F.tg_time(start, "wDT")}' if start else '')
                         + (f' · {esc(a["reason"])}' if a.get('reason') else '') + '</li>')
        body = '<h4>Что горит</h4>' + (f'<ul>{"".join(items[:40])}</ul>' if items else '<p>Ничего, всё работает.</p>')
        return body, [[F.cb('← Назад', 'st:r')]]

    # ── /mutes ──
    def mutes_body(self):
        now = time.time()
        ms = [m for m in self.state['mutes'] if not m['until'] or m['until'] > now]
        if not ms:
            return '<h4>Заглушено: ничего</h4>', [[F.cb('🔄 Обновить', 'mu:r')]]
        rows = ''.join(f'<tr><td>{esc(m["text"])}</td><td>{esc(m["rule"])}</td><td>'
                       + ('навсегда' if not m['until'] else 'до ' + F.tg_time(m['until'], 'wDT'))
                       + f'</td><td>{esc(m["by"])}</td></tr>' for m in ms)
        buttons = [[F.cb(f'🔔 {m["text"][:28]}', f'um:{m["id"]}')] for m in ms[:12]]
        buttons.append([F.cb('Вернуть всё', 'um:all', 'success'), F.cb('🔄 Обновить', 'mu:r')])
        return (f'<h4>Заглушено: {len(ms)}</h4><table bordered compact><tr><th>Что</th><th>Сбой</th>'
                f'<th>Срок</th><th>Кто</th></tr>{rows}</table>'), buttons

    # ── /settings ──
    def settings_body(self):
        s = self.settings
        lines = ''.join(f'<tr><td>{esc(t)}</td><td>{"вкл" if k not in s["off"] else "<b>выкл</b>"}</td></tr>'
                        for k, t, _ in F.CATEGORIES)
        lines += f'<tr><td>Ежедневная сводка</td><td>{"вкл" if s["daily"] else "<b>выкл</b>"}</td></tr>'
        lines += f'<tr><td>Повтор, пока не починили</td><td>раз в {_repeat_label(s["repeat"])}</td></tr>'
        quiet = QUIET_PRESETS.get(s['quiet'], s['quiet'])
        lines += f'<tr><td>Тихие часы (без звука)</td><td>{quiet}{"" if not s["quiet"] else " · " + esc(self.cfg.bot.timezone)}</td></tr>'
        body = f'<h4>Уведомления</h4><table bordered compact>{lines}</table>'
        cats = [F.cb(('✓ ' if k not in s['off'] else '✗ ') + t, f'cf:c:{k}', 'success' if k not in s['off'] else '')
                for k, t, _ in F.CATEGORIES]
        rows = [cats[i:i + 2] for i in range(0, len(cats), 2)]
        rows.append([F.cb(('✓ ' if s['daily'] else '✗ ') + 'Ежедневная сводка', 'cf:d',
                          'success' if s['daily'] else '')])
        rows.append([F.cb(_repeat_label(m), f'cf:r:{m}', 'primary' if s['repeat'] == m else '')
                     for m in REPEAT_PRESETS])
        rows.append([F.cb('Тихо: ' + t if k else 'Без тихих часов', f'cf:q:{k}', 'primary' if s['quiet'] == k else '')
                     for k, t in QUIET_PRESETS.items()])
        return body, rows

    # ── нажатия и команды ──
    def is_admin(self, user):
        return (user or {}).get('id') in self.cfg.bot.admins

    def who(self, user):
        return (user or {}).get('first_name') or (user or {}).get('username') or str((user or {}).get('id'))

    def on_callback(self, q):
        data, user = q.get('data', ''), q.get('from')
        m = q.get('message') or {}
        chat, mid = (m.get('chat') or {}).get('id'), m.get('message_id')
        mode = 'rich' if m.get('rich_message') else 'plain'
        if not self.is_admin(user):
            return 'Кнопки — только для админов мониторинга'
        kind, _, rest = data.partition(':')
        if kind == 'd':
            # не под замком: факты с проб собираются до ~20 с, алерты Grafana не должны ждать
            self.api.edit(chat, mid, mode, self.details(rest), [[F.cb('← Назад', f'b:{rest}')]])
            return ''
        with self.lock:
            if kind == 'm':
                gid, _, minutes = rest.partition(':')
                return self.mute(gid, int(minutes or 0), self.who(user))
            if kind == 'mp':
                self.api.edit(chat, mid, mode, *self.pick_body(rest))
                return ''
            if kind == 'mo':
                gid, _, idx = rest.partition(':')
                answer = self.mute_one(gid, int(idx or -1), self.who(user))
                if gid in self.state['msgs']:
                    self.api.edit(chat, mid, mode, *self.render_alert(gid))
                return answer
            if kind == 'u':
                self.unmute(gid=rest)
                return 'Уведомления возвращены'
            if kind == 'b':
                if rest in self.state['msgs']:
                    self.api.edit(chat, mid, mode, *self.render_alert(rest))
                return ''
            if kind == 'wk':
                if rest == 'end':
                    self.work_stop()
                elif rest in ('start', 'more'):
                    self.work_start()
                self.api.edit(chat, mid, mode, *self.work_body())
                return {'end': 'Работы завершены', 'start': 'Работы начаты', 'more': 'Продлено на час'}.get(rest, '')
            if kind == 'st':
                self.api.edit(chat, mid, mode, *(self.firing_body() if rest == 'f' else self.status_body()))
                return ''
            if kind in ('um', 'mu'):
                n = self.unmute(mute_id=rest) if kind == 'um' else 0
                self.api.edit(chat, mid, mode, *self.mutes_body())
                return f'Возвращено: {n}' if kind == 'um' else ''
            if kind == 'cf':
                what, _, val = rest.partition(':')
                s = self.settings
                if what == 'c':
                    s['off'] = [k for k in s['off'] if k != val] if val in s['off'] else s['off'] + [val]
                elif what == 'd':
                    s['daily'] = not s['daily']
                elif what == 'r':
                    s['repeat'] = int(val)
                elif what == 'q':
                    s['quiet'] = val if val in QUIET_PRESETS else ''
                self.save()
                self.api.edit(chat, mid, mode, *self.settings_body())
                return 'Сохранено'
        return ''

    def on_message(self, m):
        text = (m.get('text') or '').strip()
        if not text.startswith('/'):
            return
        cmd = text.split()[0][1:]
        cmd, _, at = cmd.partition('@')
        if at and self.username and at.lower() != self.username.lower():
            return                    # команда другому боту в том же чате
        if not self.is_admin(m.get('from')):
            return
        screens = {'status': self.status_body, 'mutes': self.mutes_body, 'settings': self.settings_body,
                   'start': self.status_body, 'work': self.work_body}
        if cmd not in screens:
            return
        chat = m['chat']['id']
        topic = m.get('message_thread_id') if m.get('is_topic_message') else None
        with self.lock:
            body, rows = screens[cmd]()
        self.api.send(chat, topic, body, rows)

    def poll_forever(self):
        try:
            me = self.api.call('getMe', {})
            self.username = me.get('username', '')
            self.api.call('setMyCommands', {'commands': [{'command': c, 'description': d} for c, d in COMMANDS]})
            log('bot', f'бот @{self.username} слушает кнопки и команды')
        except Exception as e:
            log('bot', f'бот не запустился: {e}')
        offset = None
        while True:
            try:
                params = {'timeout': 50, 'allowed_updates': ['message', 'callback_query']}
                if offset:
                    params['offset'] = offset
                updates = self.api.call('getUpdates', params, timeout=70)
            except Exception as e:           # не только ApiError: поток кнопок не должен умирать
                if 'Conflict' in str(e) or '409' in str(e):
                    log('bot', 'этого бота слушает кто-то ещё (другой сервис или копия reporter) — '
                               'кнопки не будут работать; нужен отдельный бот')
                    time.sleep(60)
                else:
                    log('bot', f'getUpdates: {e}')
                    time.sleep(5)
                continue
            for u in updates:
                offset = u['update_id'] + 1
                try:
                    if 'callback_query' in u:
                        q = u['callback_query']
                        answer = self.on_callback(q)
                        self.api.call('answerCallbackQuery', {'callback_query_id': q['id'], 'text': answer or ''})
                    elif 'message' in u:
                        self.on_message(u['message'])
                except Exception as e:
                    log('bot', f'ошибка при обработке нажатия: {e}')

    def start(self):
        self.sender = threading.Thread(target=self.send_forever, daemon=True)
        self.sender.start()
        threading.Thread(target=self.poll_forever, daemon=True).start()


def work_windows(cfg, since):
    """Окна режима работ после since (для сводки): [(начало, конец)]."""
    if not cfg.bot:
        return []
    state = read_json(f'{cfg.data_dir}/bot.json', {}) or {}
    return [(a, b) for a, b in state.get('work') or [] if b > since]


def daily_enabled(cfg):
    """Выключена ли сводка через /settings (если бота нет — включена всегда)."""
    if not cfg.bot:
        return True
    s = read_json(f'{cfg.data_dir}/bot.json', {}).get('settings', {})
    return s.get('daily', True)


RKN_RULE = 'Блокировка РФ: адрес в списках'


def rkn_muted(cfg):
    """Для сводки: заглушён ли в боте алерт о блокировке этого адреса (target из [rkn])."""
    if not cfg.bot:
        return lambda item: False
    now = time.time()
    targets = {m['labels'].get('target') for m in read_json(f'{cfg.data_dir}/bot.json', {}).get('mutes', [])
               if m.get('rule') == RKN_RULE and (not m.get('until') or m['until'] > now)}
    return lambda item: item.get('target') in targets
