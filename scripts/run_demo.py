"""Демонстрационный запуск: 4 узла банка (АБС, ДБО, платёжный шлюз, СУБД), ~4000 файлов, по агенту на узел.

Набор файлов синтетический (модель программного контура банка), но контроль настоящий: агенты читают
файлы, считают SHA-256, сервер сравнивает с эталонами, модель ML оценивает обнаруженные изменения.
Отдельная база backend/demo_bank.db; рабочая база integrity.db не используется и не изменяется.

  .venv/bin/python scripts/run_demo.py            # запуск (зависимости: backend/ и agent/requirements.txt в .venv) (при первом запуске создаются файлы и эталоны)
  python3 scripts/run_demo.py --reset    # пересоздать набор файлов и базу демонстрации
"""
import argparse, hashlib, json, os, shutil, signal, subprocess, sys, threading, time, webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / 'test_environment' / 'bank_demo'
DB = ROOT / 'backend' / 'demo_bank.db'
STATE = ROOT / '.integrity_state'

# узел: (папка, название системы, ответственный, модули, число файлов)
NODES = [
    ('srv-abs-01', 'АБС', 'Администратор АБС',
     ['accounts', 'ledger', 'deposits', 'loans', 'cards', 'clearing', 'tariffs', 'limits', 'customers', 'fx', 'cash', 'reports'], 1400),
    ('srv-dbo-01', 'ДБО', 'Администратор ДБО',
     ['web-portal', 'mobile-api', 'auth', 'sessions', 'payments-ui', 'statements', 'notifications', 'templates'], 1100),
    ('srv-pay-01', 'Платёжный шлюз', 'Администратор платёжного шлюза',
     ['sbp-adapter', 'swift-adapter', 'card-switch', 'routing', 'signing', 'queues'], 800),
    ('srv-db-01', 'СУБД', 'Администратор СУБД',
     ['postgres-conf', 'pg-hba', 'backup', 'replication', 'maintenance', 'extensions'], 700),
]
# вид файла: (подпапка, расширения) с долями 45 % конфигурации, 25 % сценарии, 30 % исполняемые/библиотеки
KINDS = [('conf', ['.conf', '.yaml', '.json', '.xml', '.ini', '.properties'], 45),
         ('scripts', ['.sh', '.sql', '.py'], 25),
         ('lib', ['.so', '.jar', '.bin'], 30)]


def content(key, ext):
    size = [1024, 2048, 4096, 8192, 16384, 32768][int(hashlib.md5(key.encode()).hexdigest(), 16) % 6]
    head = (f'# {key}\nversion=1.0.0\n' if ext not in ('.so', '.jar', '.bin') else '').encode()
    seed = hashlib.sha256(key.encode()).digest()
    return (head + seed * ((size - len(head)) // 32 + 1))[:size]


def plan():
    """Детерминированный перечень файлов демонстрации: [(узел, система, ответственный, путь)]."""
    rows = []
    for node, system, owner, modules, count in NODES:
        for i in range(count):
            module = modules[i % len(modules)]
            r = (i * 37) % 100
            kind, exts, _ = KINDS[0] if r < 45 else KINDS[1] if r < 70 else KINDS[2]
            ext = exts[(i // len(modules)) % len(exts)]
            name = f'{module}-{i // len(modules) + 1:03d}{ext}' if kind != 'lib' else f'lib{module.replace("-", "_")}_{i // len(modules) + 1:03d}{ext}'
            rows.append((node, system, owner, DEMO / node / module / kind / name))
    return rows


def create_dataset():
    from app.database import Base, engine, SessionLocal
    from app.models import ControlObject, Baseline, ObjectStatus
    Base.metadata.create_all(engine)
    objects, baselines = [], []
    for k, (node, system, owner, path) in enumerate(plan(), start=1):
        path.parent.mkdir(parents=True, exist_ok=True)
        data = content(str(path.relative_to(DEMO)), path.suffix)
        path.write_bytes(data)
        rel = path.relative_to(DEMO / node)
        objects.append(dict(id=k, name=f'{system} · {rel}', path=str(path), owner=owner, status=ObjectStatus.trusted))
        baselines.append(dict(id=k, object_id=k, digest=hashlib.sha256(data).hexdigest(), algorithm='sha256',
                              is_active=True, approved_by='admin: исходная установка демонстрационного контура'))
    with SessionLocal() as db:
        db.execute(ControlObject.__table__.insert(), objects)
        db.execute(Baseline.__table__.insert(), baselines)
        db.commit()
    print(f'Создан демонстрационный контур: {len(objects)} файлов на {len(NODES)} узлах', flush=True)


def main():
    ap = argparse.ArgumentParser(description='Демонстрация модуля контроля целостности (4 узла банка)')
    ap.add_argument('--port', type=int, default=8765)
    ap.add_argument('--reset', action='store_true', help='пересоздать файлы и базу демонстрации')
    ap.add_argument('--no-browser', action='store_true')
    args = ap.parse_args()
    url = f'http://127.0.0.1:{args.port}'
    site = ROOT / 'frontend' / 'dist'
    if args.reset:
        shutil.rmtree(DEMO, ignore_errors=True)
        DB.unlink(missing_ok=True)
        for node, *_ in NODES:
            (STATE / f'demo-{node}.db').unlink(missing_ok=True)
    os.environ['DATABASE_URL'] = 'sqlite:///' + str(DB)
    os.environ.setdefault('AGENT_HTTP_TIMEOUT', '30')
    # агент присылает сигнал после каждого круга проверки (~10–15 с на 1400 файлов) — порог «нет связи» с запасом
    os.environ.setdefault('MONITOR_OFFLINE_SECONDS', '30')
    os.environ.setdefault('MONITOR_DEMO_RECEIVER_ENABLED', 'true')
    os.environ.setdefault('MONITOR_RECEIVER_URL', url + '/api/demo-receiver')
    os.chdir(ROOT / 'backend')
    sys.path.insert(0, str(ROOT / 'backend'))
    first = not DB.exists()
    import uvicorn
    from fastapi.staticfiles import StaticFiles
    from app.main import app
    if first:
        create_dataset()
    app.mount('/', StaticFiles(directory=str(site), html=True), name='interface')
    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=args.port, log_level='warning'))
    agents, stopping = {}, threading.Event()
    STATE.mkdir(exist_ok=True)

    def after_start():
        for _ in range(150):
            if stopping.wait(.2): return
            if server.started: break
        else: return
        for node, *_ in NODES:
            agents[node] = subprocess.Popen([sys.executable, str(ROOT / 'agent/integrity_agent.py'), str(DEMO / node),
                                             '--api-url', url, '--agent-name', node, '--spool', str(STATE / f'demo-{node}.db')])
        (STATE / 'demo_agents.json').write_text(json.dumps({n: p.pid for n, p in agents.items()}))
        print(f'Модуль открыт: {url}  (вход: admin / local-admin-2026)', flush=True)
        if not args.no_browser: webbrowser.open(url)

    threading.Thread(target=after_start, daemon=True).start()
    try:
        server.run()
    finally:
        stopping.set()
        for p in agents.values():
            p.terminate()
        for p in agents.values():
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired: p.kill()


if __name__ == '__main__':
    main()
