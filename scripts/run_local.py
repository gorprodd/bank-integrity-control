"""Serve the built UI, real API and local agent together. No Node dependency at launch."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import threading
import webbrowser

ROOT = Path(__file__).resolve().parents[1]

def main():
    parser = argparse.ArgumentParser(description="Локальный стенд контроля целостности")
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args()
    site = ROOT / 'frontend' / 'dist'
    if not (site / 'index.html').exists():
        raise SystemExit('Сначала соберите интерфейс: cd frontend && npm ci && npm run build')
    os.environ.setdefault('MONITOR_DEMO_RECEIVER_ENABLED', 'true')
    os.environ.setdefault('MONITOR_RECEIVER_URL', f'http://127.0.0.1:{args.port}/api/demo-receiver')
    os.chdir(ROOT / 'backend')
    sys.path.insert(0, str(ROOT / 'backend'))
    os.environ.setdefault('DATABASE_URL', 'sqlite:///' + str(ROOT / 'backend' / 'integrity.db'))
    try:
        import uvicorn
        from fastapi.staticfiles import StaticFiles
        from app.main import app
    except ImportError as exc:
        raise SystemExit(f'Не хватает зависимости: {exc}. Установите backend/requirements.txt и agent/requirements.txt') from exc
    app.mount('/', StaticFiles(directory=str(site), html=True), name='interface')
    url = f'http://127.0.0.1:{args.port}'
    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=args.port))
    agent = None
    stopping = threading.Event()
    def after_start():
        nonlocal agent
        for _ in range(100):
            if stopping.wait(.2): return
            if server.started:
                break
        else: return
        if stopping.is_set(): return
        # Agent uses its own machine key; it has no interactive user role.
        agent = subprocess.Popen([sys.executable, str(ROOT/'agent/integrity_agent.py'), str(ROOT/'test_environment'),
                                  '--api-url',url,'--spool',str(ROOT/'.integrity_state/local-agent.db')])
        print(f'Модуль открыт: {url}', flush=True)
        if not args.no_browser: webbrowser.open(url)
    thread = threading.Thread(target=after_start, daemon=True)
    thread.start()
    try:
        server.run()
    finally:
        stopping.set()
        thread.join(timeout=2)
        if agent:
            agent.terminate()
            try: agent.wait(timeout=5)
            except subprocess.TimeoutExpired: agent.kill()

if __name__ == '__main__':
    main()
