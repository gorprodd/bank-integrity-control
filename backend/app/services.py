import hashlib
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Baseline, ChangeRequest, ControlObject, EventType, IntegrityEvent, ObjectStatus


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str | None:
    target = Path(path)
    try:
        before = target.stat()
    except FileNotFoundError:
        return None
    if not target.is_file():
        raise OSError("Объект не является обычным файлом")
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            digest.update(chunk)
    after = target.stat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise OSError("Файл изменился во время чтения")
    return digest.hexdigest()


def active_baseline(db: Session, object_id: int) -> Baseline | None:
    return db.scalar(select(Baseline).where(Baseline.object_id == object_id, Baseline.is_active.is_(True)))


def in_change_window(db: Session, object_id: int, now: datetime) -> ChangeRequest | None:
    return db.scalar(select(ChangeRequest).where(
        ChangeRequest.object_id == object_id,
        ChangeRequest.status == "open",
        ChangeRequest.window_start <= now,
        ChangeRequest.window_end >= now,
    ))


def check_object(db: Session, obj: ControlObject, event_type: EventType = EventType.check,
                 actual_digest: str | None = None, *, from_agent: bool = False,
                 event_uid: str | None = None, destination_path: str | None = None,
                 observed_at: datetime | None = None, read_error: str | None = None, commit: bool = True, lookup: dict | None = None) -> IntegrityEvent:
    try:
        actual = actual_digest if from_agent else sha256_file(obj.path)
    except OSError as exc:
        actual, read_error = None, type(exc).__name__
    previous_status = obj.status
    baseline = lookup["baselines"].get(obj.id) if lookup is not None else active_baseline(db, obj.id)
    now = datetime.now(timezone.utc)
    observed = observed_at or now
    if observed.tzinfo is None:
        observed = observed.replace(tzinfo=timezone.utc)
    if observed > now:
        observed = now
    expected = baseline.digest if baseline else None
    request = None
    def window():
        if lookup is None:
            return in_change_window(db, obj.id, observed)
        for candidate in lookup["windows"].get(obj.id, []):
            begin, end = candidate.window_start, candidate.window_end
            begin = begin.replace(tzinfo=timezone.utc) if begin.tzinfo is None else begin
            end = end.replace(tzinfo=timezone.utc) if end.tzinfo is None else end
            if begin <= observed <= end:
                return candidate
        return None
    if read_error:
        classification, message = "read_error", "Ошибка чтения объекта: " + read_error
    elif event_type == EventType.moved:
        obj.status = ObjectStatus.changed if baseline else ObjectStatus.no_baseline
        request = window() if baseline else None
        classification = "authorized_pending" if request else ("unauthorized" if baseline else "informational")
        if request:
            obj.status = ObjectStatus.pending
        message = "Объект перемещён: " + obj.path + " → " + (destination_path or "новый путь не передан")
    elif actual is None:
        obj.status = ObjectStatus.deleted
        request = window() if baseline else None
        classification = "authorized_pending" if request else ("unauthorized" if baseline else "informational")
        if request:
            obj.status = ObjectStatus.pending
        message = "Контролируемый объект отсутствует на узле"
        event_type = EventType.deleted
    elif baseline is None:
        obj.status = ObjectStatus.no_baseline
        classification, message = "informational", "Эталон не сформирован"
    elif actual == baseline.digest:
        obj.status = ObjectStatus.trusted
        classification, message = "trusted", "Хеш совпадает с активным эталоном"
    else:
        request = window()
        if request:
            obj.status = ObjectStatus.pending
            classification, message = "authorized_pending", "Изменение находится в согласованном окне и требует подтверждения"
        else:
            obj.status = ObjectStatus.changed
            classification, message = "unauthorized", "Обнаружено изменение вне согласованного окна"
    # A delayed observation is retained in history without replacing a newer state.
    with db.no_autoflush:
        latest_time = lookup["latest_times"].get(obj.id) if lookup is not None else db.scalar(select(func.max(IntegrityEvent.observed_at)).where(IntegrityEvent.object_id == obj.id))
    if latest_time:
        latest_time = latest_time.replace(tzinfo=timezone.utc) if latest_time.tzinfo is None else latest_time
        if observed < latest_time:
            obj.status = previous_status
    if not latest_time or observed >= latest_time:
        obj.last_checked_at = observed
    record = IntegrityEvent(
        object_id=obj.id, event_type=event_type, severity=obj.criticality,
        expected_digest=expected, actual_digest=actual, classification=classification,
        message=message, change_request_id=request.id if request else None,
        workflow_status="resolved" if classification in {"trusted", "informational"} else "new",
        event_uid=event_uid, source_path=obj.path, destination_path=destination_path,
        observed_at=observed,
    )
    db.add(record)
    if commit:
        db.commit()
        db.refresh(record)
    return record


def create_baseline(db: Session, obj: ControlObject, approved_by: str = "operator", *, commit: bool = True) -> Baseline:
    digest = sha256_file(obj.path)
    if digest is None:
        raise FileNotFoundError(obj.path)
    for old in obj.baselines:
        old.is_active = False
    baseline = Baseline(object_id=obj.id, digest=digest, algorithm="sha256", approved_by=approved_by)
    db.add(baseline)
    obj.status = ObjectStatus.trusted
    db.flush()
    if commit:
        db.commit()
    db.refresh(baseline)
    return baseline
