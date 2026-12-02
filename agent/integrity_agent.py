"""Watchdog, persistent delivery queue and periodic reconciliation."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import socket
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
import requests
try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    OBSERVER_BACKEND = "watchdog"
except ImportError:
    from polling import FileSystemEventHandler, Observer
    OBSERVER_BACKEND = "polling-50ms"


def sha256_file(path: str | Path) -> str | None:
    target = Path(path)
    if not target.is_file():
        return None
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class DurableAgent(FileSystemEventHandler):
    def __init__(self, root: Path, api_url: str, api_key: str, agent_name: str, spool: Path, poll_interval: float = 2.0, transport=None):
        self.root = root.resolve()
        self.api_url, self.agent_name = api_url.rstrip("/"), agent_name
        self.headers = {"X-Agent-Key": api_key}
        self.poll_interval = poll_interval
        self.transport = transport or requests
        spool.parent.mkdir(parents=True, exist_ok=True)
        self.spool = spool
        self.lock = threading.RLock()
        with self.connection() as db:
            db.execute("CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS states (path TEXT PRIMARY KEY, signature TEXT NOT NULL)")
        self.stop_event = threading.Event()
        self.ready = threading.Event()
        self.known: set[str] = set()
        self.observer = Observer()
        self.worker = threading.Thread(target=self.run, daemon=True)

    def connection(self):
        return sqlite3.connect(self.spool, timeout=10)

    def inside_root(self, path: str) -> bool:
        # Check lexical containment; resolve is intentionally used consistently with registration.
        try:
            Path(path).resolve().relative_to(self.root)
            return True
        except ValueError:
            return False

    def capture(self, path: str, event_type: str = "check", destination: str | None = None):
        if path not in self.known:
            return
        try:
            digest = sha256_file(destination if event_type == "moved" and destination else path)
            error = None
        except OSError as exc:
            digest, error = None, type(exc).__name__
        signature = digest or ("error:" + error if error else "missing")
        with self.lock, self.connection() as db:
            old = db.execute("SELECT signature FROM states WHERE path=?", (path,)).fetchone()
            if old and old[0] == signature and event_type != "moved":
                return
            if event_type == "check" and old and old[0] != signature:
                event_type = "deleted" if signature == "missing" else ("created" if old[0] == "missing" else "modified")
            payload = {"path": path, "event_type": event_type, "actual_digest": digest,
                       "agent_name": self.agent_name, "event_uid": str(uuid.uuid4()),
                       "destination_path": destination,
                       "observed_at": datetime.now(timezone.utc).isoformat(), "read_error": error}
            db.execute("INSERT INTO outbox(payload) VALUES (?)", (json.dumps(payload),))
            db.execute("INSERT OR REPLACE INTO states(path, signature) VALUES (?,?)", (path, "missing" if event_type == "moved" else signature))

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in {"created", "modified", "deleted", "moved"}:
            return
        path = str(Path(event.src_path).resolve())
        destination = str(Path(event.dest_path).resolve()) if event.event_type == "moved" else None
        self.capture(path, event.event_type, destination)
        if destination and destination in self.known:
            self.capture(destination, "created")

    def synchronize(self):
        response = self.transport.get(self.api_url + "/api/agent/objects", headers=self.headers, timeout=2)
        response.raise_for_status()
        new_known = {item["path"] for item in response.json() if self.inside_root(item["path"])}
        for path in new_known - self.known:
            if hasattr(self.observer, "track"):
                self.observer.track(path)
        self.known = new_known
        for path in sorted(self.known):
            self.capture(path)
        self.transport.post(self.api_url + "/api/agent/heartbeat", headers=self.headers,
                      json={"agent_name": self.agent_name, "host": socket.gethostname()}, timeout=2).raise_for_status()
        self.ready.set()

    def deliver(self):
        for _ in range(100):
            with self.lock, self.connection() as db:
                row = db.execute("SELECT id, payload FROM outbox ORDER BY id LIMIT 1").fetchone()
            if not row:
                return
            response = self.transport.post(self.api_url + "/api/agent/events", headers=self.headers,
                                     json=json.loads(row[1]), timeout=2)
            response.raise_for_status()
            with self.lock, self.connection() as db:
                db.execute("DELETE FROM outbox WHERE id=?", (row[0],))

    def pending(self):
        with self.lock, self.connection() as db:
            return db.execute("SELECT count(*) FROM outbox").fetchone()[0]

    def run(self):
        next_scan = 0.0
        while not self.stop_event.is_set():
            try:
                if time.monotonic() >= next_scan:
                    # Deliver already observed operations before taking a new snapshot.
                    self.deliver()
                    self.synchronize()
                    next_scan = time.monotonic() + self.poll_interval
                self.deliver()
            except requests.RequestException as exc:
                print("agent delivery pending:", type(exc).__name__, flush=True)
                next_scan = 0.0
            self.stop_event.wait(0.1)

    def start(self):
        self.observer.schedule(self, str(self.root), recursive=True)
        self.observer.start()
        self.worker.start()

    def stop(self):
        self.stop_event.set()
        self.observer.stop()
        self.observer.join(timeout=5)
        self.worker.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description="FIM agent")
    parser.add_argument("root", type=Path)
    parser.add_argument("--api-url", default=os.getenv("API_URL", "http://localhost:8000"))
    parser.add_argument("--api-key", default=os.getenv("AGENT_API_KEY", "demo-agent-key"))
    parser.add_argument("--agent-name", default=os.getenv("AGENT_NAME", "local-agent"))
    parser.add_argument("--poll-interval", type=float, default=2.0)
    parser.add_argument("--spool", type=Path)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    if args.once:
        for path in root.rglob("*"):
            if path.is_file():
                print(path, sha256_file(path))
        return
    spool = args.spool or root.parent / ".integrity_state" / (args.agent_name + ".db")
    from reliable_agent import ReliableAgent
    agent = ReliableAgent(root, args.api_url, args.api_key, args.agent_name, spool, args.poll_interval)
    agent.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        agent.stop()


if __name__ == "__main__":
    main()
