#!/bin/bash
cd "$(dirname "$0")" || exit 1
MODULE_PYTHON=""
for candidate in "$PWD/.venv/bin/python" /private/tmp/vkr-module-venv/bin/python /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if [ -x "$candidate" ] && "$candidate" -c 'import fastapi, uvicorn, sqlalchemy, pydantic_settings, requests' >/dev/null 2>&1; then
    MODULE_PYTHON="$candidate"
    break
  fi
done
if [ -z "$MODULE_PYTHON" ]; then
  echo "Нужны зависимости Python. Выполните python3 -m pip install -r backend/requirements.txt -r agent/requirements.txt"
else
  "$MODULE_PYTHON" scripts/run_local.py
fi
read -r -p "Нажмите Enter, чтобы закрыть окно…"
