"""Durable monitoring protocol v2. Checks continue with a cached catalog during network outages.

Each full scan is persisted before delivery, including unchanged files. A boot UUID and
per-boot scan sequence distinguish retries, restarts and reordered observations.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sqlite3
import threading
import time
import uuid

# тайм-аут HTTP-запроса агента, с (для узлов с тысячами файлов пакет сверки передаётся дольше 2 с)
HTTP_TIMEOUT = float(os.environ.get('AGENT_HTTP_TIMEOUT', '2'))

import requests
from polling import Observer


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def stable_digest(path):
    """SHA-256 файла с проверкой, что файл не заменён и не изменён во время чтения."""
    import hashlib
    import stat
    path = os.fspath(path)
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    try:
        before = os.stat(path)
    except FileNotFoundError:
        return None, None
    if not stat.S_ISREG(before.st_mode):
        return None, 'Объект не является обычным файлом'
    try:
        digest = hashlib.sha256()
        fd = os.open(path, os.O_RDONLY)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                return None, 'Нестабильное чтение: заменён файл'
            while True:
                chunk = os.read(fd, 1024*1024)
                if not chunk:
                    break
                digest.update(chunk)
            closed = os.fstat(fd)
        finally:
            os.close(fd)
        after = os.stat(path)
        if fields(before) != fields(after) or fields(opened) != fields(closed):
            return None, 'Нестабильное чтение: файл изменился'
        return digest.hexdigest(), None
    except OSError as exc:
        return None, type(exc).__name__


class ReliableAgent:
    def __init__(self, root, api_url, api_key, agent_name, spool, poll_interval=2.0, transport=None, hash_workers=None):
        self.hash_workers = hash_workers or 1  # потоки полезны для крупных файлов; для мелких быстрее последовательное чтение
        self.root = Path(root).resolve()
        self.api_url = api_url.rstrip('/')
        self.headers = {'X-Agent-Key': api_key}
        self.agent_name = agent_name
        self.spool = Path(spool)
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        self.transport = transport or requests
        self.poll_interval = poll_interval
        self.run_uid = str(uuid.uuid4())
        self.stop_event = threading.Event()
        self.wakeup = threading.Event()
        self.observer = Observer()
        self.ready = threading.Event()
        self.lock = threading.RLock()
        self.worker = threading.Thread(target=self.run, name='reliable-agent', daemon=True)
        with self.connection() as db:
            db.execute('CREATE TABLE IF NOT EXISTS monitor_outbox(id INTEGER PRIMARY KEY, endpoint TEXT NOT NULL, payload TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS monitor_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS monitor_failures(id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, reason TEXT NOT NULL)')
            db.execute('INSERT OR REPLACE INTO monitor_meta VALUES (?,?)', ('sequence:'+self.run_uid, '0'))
            row = db.execute('SELECT value FROM monitor_meta WHERE key=?', ('catalog',)).fetchone()
            self.catalog = json.loads(row[0]) if row else None
            if self.catalog is not None:
                try:
                    for obj in self.catalog['objects']:
                        Path(obj['path']).resolve().relative_to(self.root)
                except (ValueError, KeyError, TypeError):
                    self.catalog = None
            self._enqueue(db, '/api/agent/monitor/start', dict(agent_name=agent_name, run_uid=self.run_uid,
                          root=str(self.root), host=socket.gethostname()))

    def connection(self):
        return sqlite3.connect(self.spool, timeout=10)

    def _enqueue(self, db, endpoint, payload):
        db.execute('INSERT INTO monitor_outbox(endpoint,payload) VALUES (?,?)', (endpoint, json.dumps(payload)))

    def refresh_catalog(self):
        response = self.transport.get(self.api_url+'/api/agent/monitor/catalog',
                                      params={'run_uid':self.run_uid}, headers=self.headers, timeout=HTTP_TIMEOUT)
        response.raise_for_status()
        catalog = response.json()
        if self.catalog is not None and catalog.get('version') == self.catalog.get('version'):
            return  # перечень не изменился: он уже проверен и сохранён
        root, dirs, resolved = str(self.root), {}, []
        for obj in catalog['objects']:
            # Fail closed if the server unexpectedly assigns a path outside the configured root.
            # Каталог разрешается один раз, файл проверяется на символическую ссылку.
            head, tail = os.path.split(os.path.abspath(obj['path']))
            if head not in dirs:
                dirs[head] = os.path.realpath(head)
            real = os.path.join(dirs[head], tail)
            if os.path.islink(real):
                real = os.path.realpath(real)
            if not (real == root or real.startswith(root + os.sep)):
                raise ValueError('Путь объекта вне корня агента')
            resolved.append(real)
        with self.lock, self.connection() as db:
            db.execute('INSERT OR REPLACE INTO monitor_meta VALUES (?,?)', ('catalog', json.dumps(catalog)))
        if hasattr(self.observer, 'state'):
            for real in resolved:
                self.observer.track(real)
        self.catalog = catalog

    def scan(self):
        if self.catalog is None:
            return None
        # A local immutable copy prevents a catalog refresh from changing an in-flight scan.
        catalog = self.catalog
        def observe(obj):
            try:
                digest, error = stable_digest(obj['path'])
            except OSError as exc:
                digest, error = None, type(exc).__name__
            return dict(object_id=obj['id'], digest=digest, read_error=error, checked_at=timestamp())
        # Чтение и хэширование выполняются параллельно: ввод-вывод и SHA-256 освобождают GIL.
        # Порядок наблюдений совпадает с порядком перечня.
        if self.hash_workers > 1 and len(catalog['objects']) > 1:
            with ThreadPoolExecutor(max_workers=self.hash_workers) as pool:
                observations = list(pool.map(observe, catalog['objects'], chunksize=1))
        else:
            observations = [observe(obj) for obj in catalog['objects']]
        with self.lock, self.connection() as db:
            key = 'sequence:'+self.run_uid
            seq = int(db.execute('SELECT value FROM monitor_meta WHERE key=?', (key,)).fetchone()[0])+1
            payload = dict(run_uid=self.run_uid,sequence=seq,catalog_version=catalog['version'],
                           completed_at=timestamp(),observations=observations)
            # Sequence assignment and enqueue are one persistent transaction.
            self._enqueue(db, '/api/agent/monitor/scans', payload)
            db.execute('UPDATE monitor_meta SET value=? WHERE key=?', (str(seq),key))
        return payload

    def deliver(self, limit=25):
        for _ in range(limit):
            with self.lock, self.connection() as db:
                row = db.execute('SELECT id,endpoint,payload FROM monitor_outbox ORDER BY id LIMIT 1').fetchone()
            if not row:
                return
            response = self.transport.post(self.api_url+row[1],headers=self.headers,json=json.loads(row[2]),timeout=HTTP_TIMEOUT)
            response.raise_for_status()
            ack = response.json()
            if ack.get('stored') is not True:
                raise ValueError('Backend не подтвердил постоянное сохранение')
            if row[1].endswith('/scans') and ack.get('sequence') != json.loads(row[2])['sequence']:
                raise ValueError('Backend подтвердил другой номер сверки')
            with self.lock, self.connection() as db:
                db.execute('DELETE FROM monitor_outbox WHERE id=?', (row[0],))

    def heartbeat(self):
        response = self.transport.post(self.api_url+'/api/agent/monitor/heartbeat',headers=self.headers,
                                      json={'run_uid':self.run_uid},timeout=HTTP_TIMEOUT)
        response.raise_for_status()

    def pending(self):
        with self.connection() as db:
            return db.execute('SELECT count(*) FROM monitor_outbox').fetchone()[0]

    def cycle(self):
        # Network failure must not stop local checking of an already known catalog.
        network_ok = True
        try:
            self.deliver()
            self.refresh_catalog()
        except (requests.RequestException, ValueError) as exc:
            network_ok = False
            print('agent network/catalog pending:',type(exc).__name__,flush=True)
        self.scan()
        if network_ok:
            try:
                self.deliver()
                self.heartbeat()
                self.ready.set()
            except (requests.RequestException, ValueError) as exc:
                print('agent delivery pending:',type(exc).__name__,flush=True)

    def run(self):
        while not self.stop_event.is_set():
            try:
                self.cycle()
            except (sqlite3.Error, OSError) as exc:
                # Disk failure cannot be represented as successful durable observation.
                # Backend freshness expires even if a local failure record cannot be written.
                print('agent STORAGE/CHECK FAILURE:',type(exc).__name__,flush=True)
                try:
                    with self.connection() as db:
                        db.execute('INSERT INTO monitor_failures(observed_at,reason) VALUES (?,?)', (timestamp(),type(exc).__name__))
                except sqlite3.Error:
                    pass
            self.wakeup.wait(self.poll_interval)
            self.wakeup.clear()

    def on_any_event(self, event):
        if not event.is_directory and event.event_type in {'created','modified','deleted','moved'}:
            self.wakeup.set()

    def start(self):
        self.observer.schedule(self, str(self.root), recursive=True)
        self.observer.start()
        self.worker.start()

    def stop(self):
        self.stop_event.set()
        self.wakeup.set()
        self.observer.stop()
        self.observer.join(timeout=3)
        self.worker.join(timeout=6)
