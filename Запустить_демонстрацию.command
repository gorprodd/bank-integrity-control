#!/bin/zsh
# Демонстрация: 4 узла банка (АБС, ДБО, платёжный шлюз, СУБД), 4000 файлов, отдельная база backend/demo_bank.db.
# Вход: admin / local-admin-2026 или operator / local-operator-2026. Остановка — Ctrl+C.
# Пересоздать набор с нуля: добавить --reset.
cd "${0:A:h}"
[ -x .venv/bin/python ] || { python3 -m venv .venv && .venv/bin/pip install -r backend/requirements.txt -r agent/requirements.txt; }
.venv/bin/python scripts/run_demo.py "$@"
