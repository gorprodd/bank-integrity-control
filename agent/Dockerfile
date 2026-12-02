FROM python:3.12-slim
WORKDIR /agent
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY integrity_agent.py reliable_agent.py polling.py ./
CMD ["python", "-u", "integrity_agent.py", "/controlled", "--api-url", "http://backend:8000", "--spool", "/state/outbox.db"]
