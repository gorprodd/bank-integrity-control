"""Portable observer for systems without native filesystem notification packages."""
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

class FileSystemEventHandler:
    pass

class Observer:
    def __init__(self):
        self.stopped = threading.Event()
        self.thread = None
        self.state_lock = threading.RLock()
        self.pending_removed = {}
    def schedule(self, handler, path, recursive=True):
        self.handler, self.root = handler, Path(path)
    def snapshot(self):
        # Обход os.scandir: атрибуты берутся из записи каталога, корень разрешается один раз.
        result = {}
        stack = [os.path.realpath(self.root)]
        while stack:
            try:
                with os.scandir(stack.pop()) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file():
                                stat = entry.stat()
                                path = os.path.realpath(entry.path) if entry.is_symlink() else entry.path
                                result[path] = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
                        except OSError:
                            continue
            except OSError:
                continue
        return result
    def track(self, path):
        # Establish identity when a new controlled object is registered, before its next operation.
        with self.state_lock:
            target = Path(path)
            try:
                stat = target.stat()
                self.state[str(target.resolve())] = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            except OSError:
                pass
    def start(self):
        self.state = self.snapshot()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()
    def run(self):
        while not self.stopped.wait(.05):
            with self.state_lock:
                current = self.snapshot()
                old_paths, new_paths = set(self.state), set(current)
                deleted, created = old_paths-new_paths, new_paths-old_paths
                now = time.monotonic()
                for src in deleted:
                    self.pending_removed[src] = (self.state[src], now)
                for dest in sorted(created):
                    if dest in self.pending_removed:
                        self.pending_removed.pop(dest)
                        self.emit("modified", dest)
                        continue
                    src = next((p for p,(identity,_) in self.pending_removed.items()
                                if current[dest][:2] == identity[:2]), None)
                    if src:
                        self.pending_removed.pop(src)
                        self.emit("moved", src, dest)
                    else:
                        self.emit("created", dest)
                for src,(identity,since) in list(self.pending_removed.items()):
                    if now - since >= .15:
                        self.pending_removed.pop(src)
                        self.emit("deleted", src)
                for path in old_paths & new_paths:
                    if self.state[path] != current[path]: self.emit("modified",path)
                self.state = current
    def emit(self, kind, path, destination=None):
        self.handler.on_any_event(SimpleNamespace(is_directory=False,event_type=kind,src_path=path,dest_path=destination))
    def stop(self): self.stopped.set()
    def join(self, timeout=None):
        if self.thread: self.thread.join(timeout)
