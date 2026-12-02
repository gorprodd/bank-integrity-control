import os
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["MONITOR_WORKER_ENABLED"] = "false"
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app.database import Base, get_db
from app.main import app
from app.config import settings

@pytest.fixture
def client(tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    def db_session():
        with factory() as db:
            yield db
    app.dependency_overrides[get_db] = db_session
    with TestClient(app) as client:
        client.auth = (settings.admin_user, settings.admin_password)
        yield client
    app.dependency_overrides.clear()
    engine.dispose()
