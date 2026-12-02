"""Сценарий воздействий на демонстрационный контур (запускать при работающем scripts/run_demo.py).

Все изменения настоящие: файлы меняются и удаляются на диске, агент СУБД приостанавливается.
Модуль обнаруживает их сам; результаты (события, оценки ML, перерывы, уведомления) — фактические.

  python3 scripts/demo_scenario.py
"""
import argparse, json, os, signal, sys, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / 'test_environment' / 'bank_demo'
ap = argparse.ArgumentParser(); ap.add_argument('--url', default='http://127.0.0.1:8765'); args = ap.parse_args()
S = requests.Session(); S.auth = ('admin', 'local-admin-2026')


def api(method, path, **kw):
    r = S.request(method, args.url + path, timeout=60, **kw); r.raise_for_status(); return r.json()


def say(text): print(time.strftime('%H:%M:%S'), text, flush=True)


def files(node, module, kind, n):
    return sorted((DEMO / node / module / kind).iterdir())[:n]


def touch(paths, note):
    for p in paths:
        with open(p, 'ab') as f: f.write(f'\n# {note} {datetime.now().isoformat(timespec="seconds")}\n'.encode())


def wait_online(timeout=180):
    t = time.time()
    while time.time() - t < timeout:
        m = api('GET', '/api/monitor')
        if len(m['agents']) >= 4 and all(a['online'] and not a['recovery_required'] for a in m['agents']):
            return m
        time.sleep(3)
    raise SystemExit('агенты не вышли на связь')


def change_request(paths, title, hours=2):
    now = datetime.now(timezone.utc)
    for p in paths:
        api('POST', '/api/change-requests', json=dict(object_id=ids[str(p)], title=title, window_start=(now - timedelta(minutes=1)).isoformat(),
                                                      window_end=(now + timedelta(hours=hours)).isoformat()))


say('Ожидание: все 4 агента на связи и выполнили полную проверку…')
m = wait_online()
ids = {o['path']: o['id'] for o in m['objects']}
say(f'Под контролем {len(m["objects"])} файлов, агентов {len(m["agents"])}')

# 1. Плановое обновление ДБО в согласованном окне
upd = files('srv-dbo-01', 'web-portal', 'conf', 40) + files('srv-dbo-01', 'web-portal', 'lib', 20)
now = datetime.now(timezone.utc)
for p in upd:
    api('POST', '/api/change-requests', json=dict(object_id=ids[str(p)], title='Плановое обновление ДБО 2.4.1 (заявка CHG-1024)',
                                                  window_start=(now - timedelta(minutes=1)).isoformat(), window_end=(now + timedelta(hours=2)).isoformat()))
say(f'1) Согласовано окно работ и выполнено плановое обновление ДБО: {len(upd)} файлов')
touch(upd, 'release 2.4.1'); time.sleep(20)

# 1б. Плановая настройка СУБД в согласованном окне
tune = files('srv-db-01', 'maintenance', 'conf', 6)
now = datetime.now(timezone.utc)
for p in tune:
    api('POST', '/api/change-requests', json=dict(object_id=ids[str(p)], title='Плановая настройка обслуживания СУБД (заявка CHG-1031)',
                                                  window_start=(now - timedelta(minutes=1)).isoformat(), window_end=(now + timedelta(hours=2)).isoformat()))
touch(tune, 'maintenance window'); say(f'1б) По заявке изменены настройки обслуживания СУБД: {len(tune)} файлов'); time.sleep(20)

# 1в. Администратор проверил обновление ДБО и утвердил новые эталоны
want = {ids[str(p)] for p in upd}
approved = 0
for e in api('GET', '/api/events?classification=authorized_pending&limit=500'):
    if e['object_id'] in want:
        try:
            api('POST', f"/api/events/{e['id']}/approve", json={'reason': 'Обновление ДБО 2.4.1 по заявке CHG-1024 проверено, контрольные суммы сверены с дистрибутивом'}); approved += 1
        except requests.HTTPError:
            pass
say(f'1в) Администратор утвердил новые эталоны после проверки обновления ДБО: {approved} файлов'); time.sleep(15)

# 1г. Злоупотребление окном: в заявке на настройку конфигураций аутентификации подрядчик первым делом подменил библиотеку
auth_conf = files('srv-dbo-01', 'auth', 'conf', 8); auth_lib = files('srv-dbo-01', 'auth', 'lib', 1)
change_request(auth_conf + auth_lib, 'Настройка аутентификации ДБО (заявка CHG-1040)')
touch(auth_lib, 'patched by contractor'); say('1г) По заявке CHG-1040 (настройка конфигураций) первой изменена библиотека аутентификации ДБО'); time.sleep(20)
touch(auth_conf, 'auth settings'); say(f'    затем по той же заявке изменены конфигурации: {len(auth_conf)} файлов'); time.sleep(20)

# 1д. Злоупотребление окном: при обновлении модуля подписи шлюза один файл удалён
sign = files('srv-pay-01', 'signing', 'lib', 3)
change_request(sign, 'Обновление модуля подписи платёжного шлюза (заявка CHG-1045)')
touch(sign[:2], 'signing 3.1'); sign[2].unlink(); say('1д) По заявке CHG-1045 обновлены 2 библиотеки подписи, третья удалена'); time.sleep(20)

# 2. Во время согласованных работ на СУБД агент перестаёт отвечать; в это время меняется правило доступа
hba = files('srv-db-01', 'pg-hba', 'conf', 1)
change_request(hba, 'Работы по резервному копированию СУБД (заявка CHG-1050)')
pids = json.loads((ROOT / '.integrity_state' / 'demo_agents.json').read_text())
pid = pids['srv-db-01']
os.kill(pid, signal.SIGSTOP); say('2) Во время работ по заявке CHG-1050 агент узла СУБД приостановлен (имитация зависания узла)')
time.sleep(10)
touch(hba, 'trust all'); say('   во время перерыва изменён файл правил доступа к СУБД (он входит в заявку)')
time.sleep(40)
os.kill(pid, signal.SIGCONT); say('   агент СУБД возобновил работу')
wait_online()
time.sleep(10)

# 3. Изменение конфигурации маршрутизации платежей вне окна
cfg = files('srv-pay-01', 'routing', 'conf', 3)
original = {p: p.read_bytes() for p in cfg}
touch(cfg, 'route override'); say(f'3) Без заявки изменена конфигурация маршрутизации платёжного шлюза: {len(cfg)} файла'); time.sleep(20)

# 4. Удаление библиотек АБС
gone = files('srv-abs-01', 'cards', 'lib', 2)
for p in gone: p.unlink()
say(f'4) Удалены библиотеки модуля карт АБС: {len(gone)} файла'); time.sleep(20)

# 5. Массовое изменение компонентов АБС вне окна
mass = files('srv-abs-01', 'ledger', 'lib', 40) + files('srv-abs-01', 'clearing', 'scripts', 40)
touch(mass, 'mass change'); say(f'5) Массовое изменение компонентов АБС без заявки: {len(mass)} файлов'); time.sleep(20)

# 6. Администратор шлюза вернул исходные конфигурации маршрутизации
for p, data in original.items(): p.write_bytes(data)
say(f'6) Исходные конфигурации маршрутизации шлюза восстановлены: {len(original)} файла'); time.sleep(15)
say('Сценарий завершён. Результаты — во вкладках «Главная», «События» и «Машинное обучение».')
