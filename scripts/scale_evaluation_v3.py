"""Масштабное испытание (серия 3 — после оптимизации; снимки экранов отключаются CH3_SHOTS=0).
Повторное масштабное испытание с работающим web-интерфейсом и снимками экранов.
Сервер модуля запускается uvicorn по TCP (127.0.0.1), агент обменивается с ним по HTTP.
Сценарий совпадает с large_scale_evaluation.py: 10 000 файлов, 100 изменений, 50 удалений,
остановка агента, изменение во время остановки, перезапуск, отказ транспорта, восстановление.
Запуск: python3 ui_scale_evaluation.py <каталог_модуля> <каталог_результатов>
"""
import collections, csv, hashlib, json, os, platform, resource, subprocess, sys, threading, time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve()
OUT = Path(sys.argv[2]).resolve()
COUNT, HEALTHY, FRESH, OFFLINE, PORT = int(os.environ.get("CH3_COUNT", 10000)), 3, 120, int(os.environ.get("CH3_OFFLINE", 60)), int(os.environ.get("CH3_PORT", 8781))
OUT.mkdir(parents=True, exist_ok=False)
FILES = OUT / 'files'; FILES.mkdir()
SHOTS = OUT / 'screenshots'; SHOTS.mkdir()
BASE = f'http://127.0.0.1:{PORT}'
os.environ.update({
    'DATABASE_URL': 'sqlite:///' + str(OUT / 'experiment.sqlite3'),
    'MONITOR_WORKER_ENABLED': 'false',
    'MONITOR_FRESHNESS_SECONDS': str(FRESH), 'MONITOR_OFFLINE_SECONDS': str(OFFLINE),
    'MONITOR_DEMO_RECEIVER_ENABLED': 'true', 'MONITOR_RECEIVER_URL': BASE + '/api/demo-receiver',
})
sys.path.insert(0, str(ROOT / 'backend')); sys.path.insert(0, str(ROOT / 'agent'))
import requests, httpx, uvicorn
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, func
from app.main import app
from app.database import Base, engine, SessionLocal
from app.config import settings
from app.models import ControlObject, Baseline, ObjectStatus, IntegrityEvent, Notification, NotificationReceipt, MonitorScan, ObjectVerification, MonitorGap
from app import monitoring as m
from reliable_agent import ReliableAgent

Base.metadata.create_all(engine)
app.mount('/', StaticFiles(directory=str(ROOT / 'frontend' / 'dist'), html=True), name='interface')
server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=PORT, log_level='warning'))
threading.Thread(target=server.run, daemon=True).start()
for _ in range(100):
    if server.started: break
    time.sleep(.1)
assert server.started, 'сервер не запустился'

started = time.perf_counter(); stages = []; cycles = []; assertions = []; sizes = collections.Counter(); manifest = []; shots = []
AUTH = (settings.admin_user, settings.admin_password)

def log(stage, **v): print(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(), stage=stage, **v), ensure_ascii=False), flush=True)
def timed(title, fn, **meta):
    t = time.perf_counter(); cpu = time.process_time(); r = fn()
    row = dict(stage=title, seconds=time.perf_counter() - t, cpu_seconds=time.process_time() - cpu, **meta)
    stages.append(row); log(title, seconds=round(row['seconds'], 3)); return r
def check(name, cond, **details):
    assertions.append(dict(name=name, passed=bool(cond), **json.loads(json.dumps(details, default=str)))); log('assertion', name=name, passed=bool(cond))
    if not cond: raise AssertionError(name + ': ' + str(details))
def content(i):
    size = [1024] * 50 + [4096] * 30 + [16384] * 15 + [65536] * 5
    n = size[i % 100]; header = f'# Synthetic bank software component {i:05d}\nversion=1\nenabled=true\n'.encode()
    seed = hashlib.sha256(str(i).encode()).digest()
    return (header + seed * ((n - len(header) + 31) // 32))[:n]
def shoot(phase, alive=True):
    # Пока снимаются экраны, работающий агент продолжает посылать heartbeat (как в штатном режиме).
    # Heartbeat подтверждает связь, но не продлевает актуальность результатов.
    if os.environ.get('CH3_SHOTS', '1') == '0': return
    t = time.perf_counter(); stop = threading.Event()
    def beat():
        while not stop.wait(5):
            try: agent.heartbeat()
            except Exception as exc: log('heartbeat_error', error=repr(exc))
    th = threading.Thread(target=beat, daemon=True)
    if alive: th.start()
    r = subprocess.run(['node', str(Path(__file__).with_name('shots3.cjs')), BASE, str(SHOTS), phase], capture_output=True, text=True, timeout=600)
    stop.set()
    log('screenshots', phase=phase, rc=r.returncode, out=r.stdout[-400:], err=r.stderr[-400:])
    shots.append(dict(phase=phase, at=datetime.now(timezone.utc).isoformat(), seconds=time.perf_counter() - t, ok=r.returncode == 0, files=r.stdout.split()))

def setup():
    with SessionLocal() as db:
        objects = []; baselines = []
        for i in range(COUNT):
            folder = FILES / f'component_{i // 100:03d}'; folder.mkdir(exist_ok=True)
            path = folder / f'config_{i:05d}.dat'; data = content(i); path.write_bytes(data); digest = hashlib.sha256(data).hexdigest(); sizes[len(data)] += 1
            objects.append(dict(id=i + 1, name=f'Компонент {i:05d}', path=str(path), owner='Синтетический стенд', status=ObjectStatus.trusted))
            baselines.append(dict(id=i + 1, object_id=i + 1, digest=digest, algorithm='sha256', is_active=True, approved_by='test-fixture'))
            manifest.append(dict(object_id=i + 1, index=i, path=str(path), bytes=len(data), baseline_sha256=digest))
        db.execute(ControlObject.__table__.insert(), objects); db.execute(Baseline.__table__.insert(), baselines); db.commit()
    with (OUT / 'dataset_manifest.csv').open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=manifest[0]); w.writeheader(); w.writerows(manifest)
timed('prepare_files_and_fixture', setup, objects=COUNT)

class Transport:  # реальный HTTP по TCP; тайм-аут увеличен для пакета 10 000 наблюдений; отказ имитируется исключением
    offline = False
    def get(self, url, **kw):
        if self.offline: raise requests.ConnectionError('Injected transport outage')
        kw['timeout'] = 900; return requests.get(url, **kw)
    def post(self, url, **kw):
        if self.offline: raise requests.ConnectionError('Injected transport outage')
        kw['timeout'] = 900; return requests.post(url, **kw)
transport = Transport()
def make_agent(): return ReliableAgent(FILES, BASE, settings.agent_api_key, 'scale-agent', OUT / 'agent-spool.sqlite3', transport=transport)
agent = make_agent()
def snap():
    r = requests.get(BASE + '/api/monitor', auth=AUTH, timeout=600); r.raise_for_status(); return r.json()
def summ(s):
    return dict(objects=len(s['objects']), results=dict(collections.Counter(o['last_result'] for o in s['objects'])),
                control=dict(collections.Counter(o['control_state'] for o in s['objects'])), gaps=len(s['gaps']), notifications=len(s['delivery']))
def cycle(title):
    timed(title + ':deliver_pending', agent.deliver)
    timed(title + ':catalog', agent.refresh_catalog)
    payload = timed(title + ':hash_and_persist', agent.scan)
    timed(title + ':ingest', agent.deliver)
    s = timed(title + ':snapshot', snap)
    cycles.append(dict(title=title, run_uid=agent.run_uid, sequence=payload['sequence'], observations=len(payload['observations']), **summ(s)))
    log('cycle', **cycles[-1]); return s, payload

result = dict(started_at=datetime.now(timezone.utc).isoformat(), count=COUNT, platform=platform.platform(), machine=platform.machine(),
              python=sys.version, transport='uvicorn по TCP 127.0.0.1, HTTP-клиент requests; web-интерфейс открыт в Chrome (Playwright)',
              freshness_seconds=FRESH, offline_seconds=OFFLINE, stages=stages, cycles=cycles, assertions=assertions, screenshots=shots)
try:
    for k in range(HEALTHY):
        s, payload = cycle(f'healthy_{k + 1}')
        check(f'healthy_all_matching_{k + 1}', all(o['last_result'] == 'trusted' for o in s['objects']))
        check(f'healthy_current_{k + 1}', all(o['control_state'] == 'current' for o in s['objects']))
    shoot('healthy')
    altered, removed = COUNT // 100, COUNT // 200
    faults = manifest[:altered]; deleted = manifest[altered:altered + removed]
    for it in faults: Path(it['path']).write_bytes(content(it['index']) + b'\nunexpected_change=true\n')
    for it in deleted: Path(it['path']).unlink()
    s, last = cycle('changed_and_deleted')
    expected = dict(trusted=COUNT - altered - removed, changed=altered, deleted=removed)
    check('all_deviations_classified', cycles[-1]['results'] == expected, expected=expected, actual=cycles[-1]['results'])
    with SessionLocal() as db: before = db.scalar(select(func.count(IntegrityEvent.id)))
    ack = timed('exact_duplicate', lambda: requests.post(BASE + '/api/agent/monitor/scans', headers=agent.headers, json=last, timeout=600))
    ack.raise_for_status(); check('duplicate_ack', ack.json()['duplicate'] is True)
    with SessionLocal() as db: check('duplicate_no_new_events', db.scalar(select(func.count(IntegrityEvent.id))) == before)
    shoot('changed')
    wait = time.perf_counter(); time.sleep(OFFLINE + 1)
    s = timed('stopped_agent_snapshot', snap)
    check('stopped_no_current', all(o['control_state'] != 'current' for o in s['objects']), wait_seconds=time.perf_counter() - wait, states=summ(s)['control'])
    check('known_deviations_preserved', summ(s)['results'] == expected)
    shoot('stopped', alive=False)
    extra = manifest[altered + removed]; Path(extra['path']).write_bytes(content(extra['index']) + b'\nchanged_while_stopped=true\n')
    agent = make_agent(); s, last = cycle('restart_recovery'); expected['trusted'] -= 1; expected['changed'] += 1
    check('restart_found_remaining_change', summ(s)['results'] == expected)
    check('restart_current', all(o['control_state'] == 'current' for o in s['objects']))
    shoot('restart')
    transport.offline = True
    timed('outage_cycle_1', agent.cycle); timed('outage_cycle_2', agent.cycle)
    check('two_complete_packets_durable', agent.pending() == 2, pending=agent.pending())
    transport.offline = False
    s, last = cycle('outage_replay_and_fresh_scan')
    check('agent_outbox_drained', agent.pending() == 0)
    check('replay_preserves_current', all(o['control_state'] == 'current' for o in s['objects']))
    for it in faults + deleted + [extra]: Path(it['path']).write_bytes(content(it['index']))
    s, last = cycle('files_restored')
    check('restored_all_matching', summ(s)['results'] == {'trusted': COUNT})
    with SessionLocal() as db:
        bl = db.scalars(select(Baseline).order_by(Baseline.id)).all()
        check('original_baselines_unchanged', len(bl) == COUNT and all(x.digest == manifest[i]['baseline_sha256'] for i, x in enumerate(bl)))
    def reject(*a, **k): raise httpx.ConnectError('Injected receiver outage')
    with SessionLocal() as db:
        ids = list(db.scalars(select(Notification.id).where(Notification.status != 'delivered').order_by(Notification.id).limit(25)))
        timed('receiver_outage_sample_25', lambda: m.dispatch(db, post=reject, limit=25)); db.commit()
        check('receiver_failure_keeps_notifications', all(db.get(Notification, i).status == 'retry' for i in ids))
    time.sleep(2.1)
    delivered = 0; t = time.perf_counter()
    for _ in range(25):
        with SessionLocal() as db: delivered += m.dispatch(db, post=httpx.post, limit=1); db.commit()
    stages.append(dict(stage='receiver_delivery_sample_25', seconds=time.perf_counter() - t))
    with SessionLocal() as db: receipts = db.scalar(select(func.count(NotificationReceipt.notification_uid)))
    check('receiver_saved_sample', delivered == 25 and receipts == 25, delivered=delivered, receipts=receipts)
    rep = timed('json_full_report', lambda: requests.get(BASE + '/api/monitor/report?format=json', auth=AUTH, timeout=600))
    rep.raise_for_status(); (OUT / 'report.json').write_text(rep.text)
    check('report_contains_all_objects', len(rep.json()['objects']) == COUNT)
    shoot('final')
    result['passed'] = all(a['passed'] for a in assertions)
except Exception as exc:
    result['passed'] = False; result['error'] = repr(exc); log('FAILED', error=repr(exc))
finally:
    result['finished_at'] = datetime.now(timezone.utc).isoformat(); result['elapsed_seconds'] = time.perf_counter() - started
    result['max_rss_bytes'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == 'darwin' else 1024)
    with SessionLocal() as db:
        result['persisted_counts'] = {mm.__tablename__: db.scalar(select(func.count()).select_from(mm)) for mm in [ControlObject, Baseline, MonitorScan, ObjectVerification, IntegrityEvent, Notification, NotificationReceipt, MonitorGap]}
        result['delivery_status_counts'] = dict(db.execute(select(Notification.status, func.count()).group_by(Notification.status)).all())
    (OUT / 'summary.json').write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    with (OUT / 'stages.csv').open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=['stage', 'seconds', 'cpu_seconds', 'objects'], extrasaction='ignore'); w.writeheader(); w.writerows(stages)
    server.should_exit = True
    log('finished', passed=result['passed'], elapsed=result['elapsed_seconds'])
sys.exit(0 if result['passed'] else 1)
