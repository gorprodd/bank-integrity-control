from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import identity, administrator
from .config import settings
from .database import Base, engine, get_db
from .models import AuditEntry, ChangeRequest, Agent, Baseline, ControlObject, EventType, EventRisk, IntegrityEvent, ObjectStatus
from .schemas import Reason, EventReview, AgentHeartbeat, AgentEvent, BaselineRead, ChangeRequestCreate, ChangeRequestRead, EventRead, ObjectCreate, ObjectRead
from .services import active_baseline, check_object, create_baseline, sha256_file

app = FastAPI(title=settings.app_name, version="1.0.0")



@app.on_event("startup")
def startup() -> None:
    Base.metadata.create_all(bind=engine)
    # Additive migration for databases created by version 1.0.
    columns = {column["name"] for column in inspect(engine).get_columns("integrity_events")}
    with engine.begin() as conn:
        for name, sql_type in (("event_uid", "VARCHAR(64)"), ("source_path", "VARCHAR(1024)"),
                               ("destination_path", "VARCHAR(1024)"), ("observed_at", "TIMESTAMP"),
                               ("workflow_status", "VARCHAR(32) DEFAULT 'new' NOT NULL"),
                               ("resolution", "VARCHAR(32) DEFAULT 'unknown' NOT NULL"),
                               ("assignee", "VARCHAR(255) DEFAULT '' NOT NULL")):
            if name not in columns:
                conn.execute(text(f"ALTER TABLE integrity_events ADD COLUMN {name} {sql_type}"))
        if "workflow_status" not in columns:
            conn.execute(text("UPDATE integrity_events SET workflow_status = 'resolved' WHERE classification IN ('trusted', 'informational')"))
        conn.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ix_integrity_events_event_uid ON integrity_events(event_uid)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_events_object_observed ON integrity_events(object_id, observed_at)"))
        monitor_columns = {column["name"] for column in inspect(conn).get_columns("monitor_runs")}
        if "recovery_after" not in monitor_columns:
            conn.execute(text("ALTER TABLE monitor_runs ADD COLUMN recovery_after TIMESTAMP"))


def object_read(db: Session, obj: ControlObject) -> ObjectRead:
    baseline = next((x for x in obj.baselines if x.is_active), None)
    try:
        current = sha256_file(obj.path)
    except OSError:
        current = None
    return ObjectRead(
        id=obj.id, name=obj.name, path=obj.path, object_type=obj.object_type,
        criticality=obj.criticality.value, owner=obj.owner, status=obj.status.value,
        last_checked_at=obj.last_checked_at, current_digest=current,
        baseline_digest=baseline.digest if baseline else None,
    )


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/dashboard", dependencies=[Depends(identity)])
def dashboard(db: Session = Depends(get_db)) -> dict[str, int | datetime | None]:
    objects = db.scalars(select(ControlObject)).all()
    events = db.scalar(select(func.count(IntegrityEvent.id))) or 0
    violations = sum(1 for obj in objects if obj.status.value in {"changed", "deleted"})
    agents = db.scalar(select(func.count(Agent.id))) or 0
    last_event = db.scalar(select(func.max(IntegrityEvent.detected_at)))
    now = datetime.now(timezone.utc)
    from .workspace import utc
    needs_review = db.scalar(select(func.count(IntegrityEvent.id)).where(IntegrityEvent.workflow_status == "new")) or 0
    awaiting = db.scalar(select(func.count(IntegrityEvent.id)).where(IntegrityEvent.classification == "authorized_pending")) or 0
    disconnected = sum((now - utc(a.last_seen_at)).total_seconds() > 60 for a in db.scalars(select(Agent)).all())
    problems = sum(o.status == ObjectStatus.no_baseline or not o.last_checked_at or (now - utc(o.last_checked_at)).total_seconds() > 60 for o in objects)
    errors = db.scalar(select(func.count(IntegrityEvent.id)).where(IntegrityEvent.classification == "read_error", IntegrityEvent.workflow_status != "resolved")) or 0
    return {"objects": len(objects), "violations": violations, "agents": agents, "events": events, "last_event": last_event,
            "needs_review": needs_review, "awaiting_approval": awaiting, "control_problems": problems + disconnected + errors}


@app.get("/api/objects", response_model=list[ObjectRead], dependencies=[Depends(identity)])
def list_objects(db: Session = Depends(get_db)) -> list[ObjectRead]:
    return [object_read(db, obj) for obj in db.scalars(select(ControlObject).order_by(ControlObject.id)).all()]


@app.post("/api/objects", response_model=ObjectRead, status_code=status.HTTP_201_CREATED)
def register_object(payload: ObjectCreate, db: Session = Depends(get_db), user: dict = Depends(administrator)) -> ObjectRead:
    canonical_path = str(Path(payload.path).resolve())
    if db.scalar(select(ControlObject).where(ControlObject.path == canonical_path)):
        raise HTTPException(409, "Объект с таким путём уже зарегистрирован")
    obj = ControlObject(**{**payload.model_dump(), "path": canonical_path})
    db.add(obj)
    db.flush()
    audit(db, user, "register_object", "Объект добавлен под контроль", obj.id)
    db.commit()
    db.refresh(obj)
    return object_read(db, obj)


@app.get("/api/objects/{object_id}", response_model=ObjectRead, dependencies=[Depends(identity)])
def get_object(object_id: int, db: Session = Depends(get_db)) -> ObjectRead:
    obj = db.get(ControlObject, object_id)
    if not obj:
        raise HTTPException(404, "Объект не найден")
    return object_read(db, obj)


@app.post("/api/objects/{object_id}/check", response_model=EventRead, dependencies=[Depends(identity)])
def check_registered_object(object_id: int, db: Session = Depends(get_db), user: dict = Depends(identity)) -> EventRead:
    obj = db.get(ControlObject, object_id)
    if not obj:
        raise HTTPException(404, "Объект не найден")
    event = check_object(db, obj)
    from .monitoring import record_manual
    record_manual(db, obj, event)
    audit(db, user, "check_object", "Проверка по запросу пользователя", obj.id, event.id)
    db.commit()
    return event_read(db, event)


@app.post("/api/objects/{object_id}/baseline", response_model=BaselineRead)
def baseline_object(object_id: int, payload: Reason, db: Session = Depends(get_db), user: dict = Depends(administrator)) -> BaselineRead:
    obj = db.get(ControlObject, object_id)
    if not obj:
        raise HTTPException(404, "Объект не найден")
    try:
        baseline = create_baseline(db, obj, approved_by=user["name"], commit=False)
        audit(db, user, "create_baseline", payload.reason, obj.id)
        db.commit()
        db.refresh(baseline)
        return baseline
    except OSError as exc:
        raise HTTPException(422, f"Файл не найден: {exc}") from exc


@app.get("/api/events", response_model=list[EventRead], dependencies=[Depends(identity)])
def list_events(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                object_id: int | None = None, severity: str | None = None,
                event_type: str | None = None, workflow_status: str | None = None,
                resolution: str | None = None, classification: str | None = None,
                start: datetime | None = None, end: datetime | None = None,
                q: str = "", db: Session = Depends(get_db)):
    query = filtered_events(object_id, severity, event_type, workflow_status, resolution, classification, start, end, q)
    return [event_read(db, event) for event in db.scalars(query.offset(offset).limit(limit)).all()]


@app.post("/api/events/{event_id}/approve", response_model=EventRead)
def approve_event(event_id: int, payload: Reason, db: Session = Depends(get_db), user: dict = Depends(administrator)) -> EventRead:
    event = db.scalar(select(IntegrityEvent).where(IntegrityEvent.id == event_id).with_for_update())
    if not event:
        raise HTTPException(404, "Событие не найдено")
    if event.classification != "authorized_pending" or not event.actual_digest or event.event_type in {EventType.deleted, EventType.moved}:
        raise HTTPException(409, "Событие не ожидает подтверждения содержимого")
    obj = db.scalar(select(ControlObject).where(ControlObject.id == event.object_id).with_for_update())
    baseline = active_baseline(db, obj.id)
    latest = db.scalar(select(IntegrityEvent).where(IntegrityEvent.object_id == obj.id).order_by(IntegrityEvent.id.desc()).limit(1))
    try:
        current = sha256_file(obj.path)
    except OSError as exc:
        raise HTTPException(409, "Файл недоступен для подтверждения") from exc
    newest_observation = db.scalar(select(func.max(IntegrityEvent.observed_at)).where(IntegrityEvent.object_id == obj.id))
    if (current != event.actual_digest or not baseline or baseline.digest != event.expected_digest
            or (newest_observation and event.observed_at and newest_observation > event.observed_at)
            or latest.id != event.id or not event.change_request_id):
        raise HTTPException(409, "Состояние устарело. Выполните новую проверку объекта")
    for old in obj.baselines:
        old.is_active = False
    db.add(Baseline(object_id=obj.id, digest=current, algorithm="sha256", approved_by=user["name"]))
    obj.status = ObjectStatus.trusted
    event.classification = "approved"
    event.message = "Текущее состояние проверено и подтверждено администратором " + user["name"]
    audit(db, user, "approve_event", payload.reason, obj.id, event.id)
    db.commit()
    db.refresh(event)
    return event_read(db, event)


def event_read(db: Session, event: IntegrityEvent) -> EventRead:
    obj = db.get(ControlObject, event.object_id)
    risk = db.get(EventRisk, event.id)
    return EventRead(
        id=event.id, object_id=event.object_id, event_type=event.event_type.value,
        severity=event.severity.value, expected_digest=event.expected_digest,
        actual_digest=event.actual_digest, classification=event.classification,
        message=event.message, change_request_id=event.change_request_id,
        detected_at=event.detected_at, object_name=obj.name if obj else None,
        workflow_status=event.workflow_status, resolution=event.resolution, assignee=event.assignee,
        event_uid=event.event_uid, source_path=event.source_path,
        destination_path=event.destination_path, observed_at=event.observed_at,
        risk_score=risk.score if risk else None, risk_level=risk.level if risk else None,
    )


@app.post("/api/agent/events", response_model=EventRead)
def agent_event(payload: AgentEvent, x_agent_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> EventRead:
    from secrets import compare_digest
    if not x_agent_key or not compare_digest(x_agent_key, settings.agent_api_key):
        raise HTTPException(401, "Недействительный ключ агента")
    if payload.event_uid:
        existing = db.scalar(select(IntegrityEvent).where(IntegrityEvent.event_uid == payload.event_uid))
        if existing:
            return event_read(db, existing)
    obj = db.scalar(select(ControlObject).where(ControlObject.path == str(Path(payload.path).resolve())))
    if not obj:
        raise HTTPException(404, "Объект с таким путём не зарегистрирован")
    agent = db.scalar(select(Agent).where(Agent.name == payload.agent_name))
    if not agent:
        agent = Agent(name=payload.agent_name, host="local", status="online")
        db.add(agent)
    else:
        agent.last_seen_at = datetime.now(timezone.utc)
    try:
        event = check_object(db, obj, EventType(payload.event_type), payload.actual_digest,
                             from_agent=True, event_uid=payload.event_uid, destination_path=payload.destination_path,
                             observed_at=payload.observed_at, read_error=payload.read_error)
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(IntegrityEvent).where(IntegrityEvent.event_uid == payload.event_uid)) if payload.event_uid else None
        if not existing:
            raise
        return event_read(db, existing)
    return event_read(db, event)


@app.post("/api/change-requests", response_model=ChangeRequestRead, status_code=status.HTTP_201_CREATED)
def create_change_request(payload: ChangeRequestCreate, db: Session = Depends(get_db), user: dict = Depends(administrator)) -> ChangeRequestRead:
    from .models import ChangeRequest
    if not db.get(ControlObject, payload.object_id):
        raise HTTPException(404, "Объект не найден")
    request = ChangeRequest(**{**payload.model_dump(), "requested_by": user["name"]})
    db.add(request)
    db.flush()
    audit(db, user, "create_window", request.title, request.object_id)
    db.commit()
    db.refresh(request)
    return request


@app.get("/api/session")
def session_info(user: dict = Depends(identity)) -> dict:
    return user


def agent_access(x_agent_key: str | None = Header(default=None)) -> None:
    from secrets import compare_digest
    if not x_agent_key or not compare_digest(x_agent_key, settings.agent_api_key):
        raise HTTPException(401, "Недействительный ключ агента")


@app.get("/api/agent/objects", dependencies=[Depends(agent_access)])
def agent_objects(db: Session = Depends(get_db)) -> list[dict]:
    return [{"path": obj.path} for obj in db.scalars(select(ControlObject)).all()]


@app.post("/api/agent/heartbeat", dependencies=[Depends(agent_access)])
def heartbeat(payload: AgentHeartbeat, db: Session = Depends(get_db)) -> dict:
    agent = db.scalar(select(Agent).where(Agent.name == payload.agent_name))
    if not agent:
        agent = Agent(name=payload.agent_name, host=payload.host, status="online")
        db.add(agent)
    agent.last_seen_at = datetime.now(timezone.utc)
    db.commit()
    return {"status": "online"}


# Review and reporting routes use the full database selection, independent of journal pagination.
from .workspace import install_routes, audit, filtered_events
install_routes(app, event_read, object_read)


from .monitoring import install as install_monitoring, start_worker, stop_worker
install_monitoring(app)
app.add_event_handler("startup", start_worker)
app.add_event_handler("shutdown", stop_worker)


from .insights import install as install_insights
install_insights(app)
