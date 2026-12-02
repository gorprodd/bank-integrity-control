"""Измерение времени обнаружения изменения (MTTD) и времени доведения уведомления до получателя.

Стенд: 10 000 контролируемых файлов, сервер uvicorn по TCP, агент в штатном режиме
(собственный цикл сверок, интервал опроса 2 с), фоновый обработчик сервера включён.
В каждом опыте изменяется один случайный файл и фиксируются:
  t_change   — момент завершения записи изменения в файл;
  t_detect   — момент регистрации события отклонения сервером (integrity_events.detected_at);
  t_deliver  — момент подтверждённого сохранения уведомления получателем (notification_receipts.stored_at).
Запуск: python3 scripts/detection_time_evaluation.py <каталог_модуля> <каталог_результатов>
"""
import csv, hashlib, json, os, platform, random, statistics, sys, threading, time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(sys.argv[1]).resolve(); OUT = Path(sys.argv[2]).resolve()
COUNT, TRIALS, PORT, SEED = int(os.environ.get('MTTD_COUNT', 10000)), int(os.environ.get('MTTD_TRIALS', 30)), 8791, 20261112
OUT.mkdir(parents=True, exist_ok=False); FILES = OUT / 'files'; FILES.mkdir()
BASE = f'http://127.0.0.1:{PORT}'
os.environ.update({'DATABASE_URL': 'sqlite:///' + str(OUT / 'experiment.sqlite3'), 'MONITOR_WORKER_ENABLED': 'true',
                   'MONITOR_FRESHNESS_SECONDS': '120', 'MONITOR_OFFLINE_SECONDS': '60',
                   'MONITOR_DEMO_RECEIVER_ENABLED': 'true', 'MONITOR_RECEIVER_URL': BASE + '/api/demo-receiver'})
sys.path.insert(0, str(ROOT / 'backend')); sys.path.insert(0, str(ROOT / 'agent'))
import requests, uvicorn
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from app.main import app
from app.database import Base, engine, SessionLocal
from app.config import settings
from app.models import ControlObject, Baseline, ObjectStatus, IntegrityEvent, Notification, NotificationReceipt, EventRisk
from reliable_agent import ReliableAgent

Base.metadata.create_all(engine)
def content(i):
    size = ([1024] * 50 + [4096] * 30 + [16384] * 15 + [65536] * 5)[i % 100]
    header = f'# Synthetic bank software component {i:05d}\nversion=1\nenabled=true\n'.encode()
    return (header + hashlib.sha256(str(i).encode()).digest() * ((size - len(header) + 31) // 32))[:size]
paths = []
with SessionLocal() as db:
    objects, baselines = [], []
    for i in range(COUNT):
        folder = FILES / f'component_{i // 100:03d}'; folder.mkdir(exist_ok=True)
        path = folder / f'config_{i:05d}.dat'; data = content(i); path.write_bytes(data); paths.append(path)
        objects.append(dict(id=i + 1, name=f'Компонент {i:05d}', path=str(path), owner='Синтетический стенд', status=ObjectStatus.trusted))
        baselines.append(dict(id=i + 1, object_id=i + 1, digest=hashlib.sha256(data).hexdigest(), algorithm='sha256', is_active=True, approved_by='test-fixture'))
    db.execute(ControlObject.__table__.insert(), objects); db.execute(Baseline.__table__.insert(), baselines); db.commit()

server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=PORT, log_level='warning'))
threading.Thread(target=server.run, daemon=True).start()
for _ in range(100):
    if server.started: break
    time.sleep(.1)
assert server.started

class Transport:  # увеличенный тайм-аут для пакета из 10 000 наблюдений
    def get(self, url, **kw): kw['timeout'] = 120; return requests.get(url, **kw)
    def post(self, url, **kw): kw['timeout'] = 120; return requests.post(url, **kw)
agent = ReliableAgent(FILES, BASE, settings.agent_api_key, 'mttd-agent', OUT / 'agent-spool.sqlite3', poll_interval=2.0, transport=Transport())
agent.start()
assert agent.ready.wait(180), 'агент не выполнил первую сверку'
time.sleep(10)  # установившийся режим

def utc(value): return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
def wait_for(object_id, after, kind, classification, limit=180):
    detected = delivered = risk = None; deadline = time.time() + limit
    while time.time() < deadline and not (detected and delivered):
        try:
            detected, delivered, risk = poll(object_id, after, kind, classification, detected, delivered, risk)
        except OperationalError:
            pass  # база занята записью пакета сверки: повторить опрос
        time.sleep(0.05)
    return detected, delivered, risk

def poll(object_id, after, kind, classification, detected, delivered, risk):
    if True:
        with SessionLocal() as db:
            if not detected:
                event = db.scalar(select(IntegrityEvent).where(IntegrityEvent.object_id == object_id, IntegrityEvent.classification == classification,
                                                               IntegrityEvent.detected_at >= after).order_by(IntegrityEvent.id.desc()))
                if event:
                    detected = utc(event.detected_at); item = db.get(EventRisk, event.id); risk = (item.level, item.score) if item else None
            if not delivered:
                row = db.execute(select(NotificationReceipt.stored_at).join(Notification, Notification.notification_uid == NotificationReceipt.notification_uid)
                                 .where(Notification.object_id == object_id, Notification.kind == kind, Notification.created_at >= after)).first()
                if row: delivered = utc(row[0])
    return detected, delivered, risk

rng = random.Random(SEED); rows = []
try:
    for trial, index in enumerate(rng.sample(range(COUNT), TRIALS), start=1):
        time.sleep(rng.uniform(0, 6))  # случайная фаза относительно цикла агента
        path = paths[index]
        path.write_bytes(content(index) + b'\nunexpected_change=true\n'); changed = datetime.now(timezone.utc)
        detected, delivered, risk = wait_for(index + 1, changed, 'object_deviation', 'unauthorized')
        assert detected and delivered, f'опыт {trial}: изменение не обнаружено или уведомление не доставлено'
        row = dict(trial=trial, object_id=index + 1, changed_at=changed.isoformat(), detect_seconds=(detected - changed).total_seconds(),
                   deliver_seconds=(delivered - changed).total_seconds(), risk_level=risk[0] if risk else '', risk_score=risk[1] if risk else '')
        rows.append(row); print(json.dumps(row, ensure_ascii=False), flush=True)
        path.write_bytes(content(index)); restored = datetime.now(timezone.utc)
        wait_for(index + 1, restored, 'object_restored', 'trusted')
finally:
    agent.stop(); server.should_exit = True
def stats(key):
    values = [r[key] for r in rows]
    return dict(mean=statistics.mean(values), median=statistics.median(values), min=min(values), max=max(values), stdev=statistics.stdev(values))
summary = dict(count=COUNT, trials=len(rows), poll_interval_seconds=2.0, platform=platform.platform(), python=sys.version,
               detect_seconds=stats('detect_seconds'), deliver_seconds=stats('deliver_seconds'),
               finished_at=datetime.now(timezone.utc).isoformat())
(OUT / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf8')
with (OUT / 'trials.csv').open('w', encoding='utf-8-sig', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(json.dumps(summary, ensure_ascii=False, indent=2))
