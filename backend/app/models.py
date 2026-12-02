from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import Index, DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Criticality(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ObjectStatus(str, Enum):
    trusted = "trusted"
    changed = "changed"
    deleted = "deleted"
    no_baseline = "no_baseline"
    pending = "pending"


class EventType(str, Enum):
    created = "created"
    modified = "modified"
    deleted = "deleted"
    moved = "moved"
    check = "check"


class ControlObject(Base):
    __tablename__ = "control_objects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    path: Mapped[str] = mapped_column(String(1024), unique=True, index=True)
    object_type: Mapped[str] = mapped_column(String(64), default="file")
    criticality: Mapped[Criticality] = mapped_column(default=Criticality.medium)
    owner: Mapped[str] = mapped_column(String(255), default="security")
    status: Mapped[ObjectStatus] = mapped_column(default=ObjectStatus.no_baseline)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    baselines: Mapped[list["Baseline"]] = relationship(back_populates="control_object", cascade="all, delete-orphan")
    events: Mapped[list["IntegrityEvent"]] = relationship(back_populates="control_object", cascade="all, delete-orphan")


class Baseline(Base):
    __tablename__ = "baselines"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    object_id: Mapped[int] = mapped_column(ForeignKey("control_objects.id"), index=True)
    algorithm: Mapped[str] = mapped_column(String(32), default="sha256")
    digest: Mapped[str] = mapped_column(String(64))
    is_active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    approved_by: Mapped[str | None] = mapped_column(String(255))
    control_object: Mapped[ControlObject] = relationship(back_populates="baselines")


class ChangeRequest(Base):
    __tablename__ = "change_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    object_id: Mapped[int] = mapped_column(ForeignKey("control_objects.id"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(32), default="open")
    requested_by: Mapped[str] = mapped_column(String(255), default="operator")


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    host: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(32), default="online")
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntegrityEvent(Base):
    __tablename__ = "integrity_events"
    __table_args__ = (Index("ix_events_object_observed", "object_id", "observed_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    object_id: Mapped[int] = mapped_column(ForeignKey("control_objects.id"), index=True)
    event_type: Mapped[EventType] = mapped_column(default=EventType.check)
    severity: Mapped[Criticality] = mapped_column(default=Criticality.medium)
    expected_digest: Mapped[str | None] = mapped_column(String(64))
    actual_digest: Mapped[str | None] = mapped_column(String(64))
    classification: Mapped[str] = mapped_column(String(32), default="informational")
    message: Mapped[str] = mapped_column(Text, default="")
    change_request_id: Mapped[int | None] = mapped_column(ForeignKey("change_requests.id"))
    workflow_status: Mapped[str] = mapped_column(String(32), default="new", server_default="new")
    resolution: Mapped[str] = mapped_column(String(32), default="unknown", server_default="unknown")
    assignee: Mapped[str] = mapped_column(String(255), default="", server_default="")
    event_uid: Mapped[str | None] = mapped_column(String(64), unique=True, index=True)
    source_path: Mapped[str | None] = mapped_column(String(1024))
    destination_path: Mapped[str | None] = mapped_column(String(1024))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, server_default=func.now())
    control_object: Mapped[ControlObject] = relationship(back_populates="events")


class AuditEntry(Base):
    __tablename__ = "audit_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    object_id: Mapped[int | None] = mapped_column(ForeignKey("control_objects.id"), index=True)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("integrity_events.id"), index=True)
    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

# Monitoring protocol v2. Separate tables preserve legacy event and baseline history.
class MonitorRun(Base):
    __tablename__ = 'monitor_runs'
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_uid: Mapped[str] = mapped_column(String(64), unique=True)
    agent_name: Mapped[str] = mapped_column(String(255), index=True)
    root: Mapped[str] = mapped_column(String(1024))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    active: Mapped[bool] = mapped_column(default=True)
    head_sequence: Mapped[int] = mapped_column(Integer, default=0)
    recovery_required: Mapped[bool] = mapped_column(default=True)
    recovery_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MonitorScan(Base):
    __tablename__ = 'monitor_scans'
    __table_args__ = (Index('ix_monitor_scan_sequence', 'run_id', 'sequence', unique=True),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey('monitor_runs.id'), index=True)
    sequence: Mapped[int] = mapped_column(Integer)
    catalog_version: Mapped[str] = mapped_column(String(64))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    complete: Mapped[bool] = mapped_column(default=False)
    errors: Mapped[int] = mapped_column(Integer, default=0)
    outcome: Mapped[str] = mapped_column(String(64))
    payload_hash: Mapped[str] = mapped_column(String(64))


class ObjectVerification(Base):
    __tablename__ = 'object_verifications'
    object_id: Mapped[int] = mapped_column(ForeignKey('control_objects.id'), primary_key=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey('monitor_runs.id'))
    sequence: Mapped[int] = mapped_column(Integer, default=0)
    baseline_id: Mapped[int | None] = mapped_column(Integer)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    digest: Mapped[str | None] = mapped_column(String(64))
    read_error: Mapped[str | None] = mapped_column(String(255))
    result: Mapped[str] = mapped_column(String(32))
    catalog_version: Mapped[str] = mapped_column(String(64), default='manual')


class MonitorGap(Base):
    __tablename__ = 'monitor_gaps'
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_name: Mapped[str] = mapped_column(String(255), index=True)
    run_id: Mapped[int] = mapped_column(ForeignKey('monitor_runs.id'))
    reason: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    description: Mapped[str] = mapped_column(Text)


class MonitorSignal(Base):
    __tablename__ = 'monitor_signals'
    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class Notification(Base):
    __tablename__ = 'notification_outbox'
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    notification_uid: Mapped[str] = mapped_column(String(64), unique=True)
    kind: Mapped[str] = mapped_column(String(64))
    object_id: Mapped[int | None] = mapped_column(Integer)
    payload: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default='queued')
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(255))


class NotificationReceipt(Base):
    __tablename__ = 'notification_receipts'
    notification_uid: Mapped[str] = mapped_column(String(64), primary_key=True)
    payload: Mapped[str] = mapped_column(Text)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EventRisk(Base):
    """Оценка события моделью машинного обучения. Отдельная таблица не меняет журнал событий."""
    __tablename__ = 'event_risks'
    event_id: Mapped[int] = mapped_column(ForeignKey('integrity_events.id'), primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    level: Mapped[str] = mapped_column(String(32))
    features: Mapped[str] = mapped_column(Text)
    model_version: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
