"""Monitoring v2: verified evidence, coverage, durable observations and outbound notifications.

Heartbeat is deliberately independent of file evidence. No automatic baseline replacement.
The protocol assumes a trusted agent/OS; it is not remote hardware attestation.
"""
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from hashlib import sha256
from html import escape
import csv
import io
import json
import os
from pathlib import Path
from secrets import compare_digest
import threading
import uuid

import httpx
from fastapi import Depends, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from .auth import identity
from .config import settings
from .database import get_db, SessionLocal
from .models import (Agent, ControlObject, EventType, IntegrityEvent, MonitorRun, MonitorScan,
                     ObjectVerification, MonitorGap, MonitorSignal, Notification, NotificationReceipt, Baseline, ChangeRequest, EventRisk)
from . import anomaly
from .services import active_baseline, check_object


LABELS = {'trusted':'Соответствовал эталону','changed':'Обнаружено изменение','deleted':'Файл отсутствовал',
          'no_baseline':'Нет эталона','pending':'Изменение в плановом окне','current':'Актуален по регламенту',
          'never_checked':'Нет подтверждённой проверки','stale':'Результат устарел','offline':'Нет связи',
          'recovering':'Нужна повторная сверка','config_changed':'Изменены условия контроля','read_error':'Ошибка чтения',
          'startup':'Первичная сверка','restart':'Перезапуск агента','sequence':'Недостающие наблюдения',
          'partial':'Неполный охват','catalog_changed':'Изменён перечень','queued':'Ожидает отправки',
          'retry':'Повторная отправка','delivered':'Доставлено','object_deviation':'Отклонение / проблема проверки',
          'object_restored':'Соответствие восстановлено','control_unavailable':'Контроль требует внимания',
          'control_restored':'Контроль восстановлен','suspicious':'Подозрительное изменение','typical':'Типичное изменение'}

def label(value):
    return LABELS.get(str(value), str(value) if value is not None else 'Нет сведений')


def now():
    return datetime.now(timezone.utc)


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def age(value):
    return max(0, (now() - utc(value)).total_seconds()) if value else float('inf')


def compact(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str)


def agent_auth(x_agent_key: str | None = Header(default=None)):
    if not x_agent_key or not compare_digest(x_agent_key, settings.agent_api_key):
        raise HTTPException(401, 'Недействительный ключ агента')


class StartRun(BaseModel):
    agent_name: str = Field(min_length=1, max_length=255)
    run_uid: str = Field(min_length=1, max_length=64)
    root: str = Field(min_length=1, max_length=1024)
    host: str = Field(default='local', max_length=255)


class Observation(BaseModel):
    object_id: int = Field(gt=0)
    checked_at: datetime
    digest: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')
    read_error: str | None = Field(default=None, max_length=255)

    @model_validator(mode='after')
    def valid(self):
        if self.checked_at.tzinfo is None:
            raise ValueError('Нужен часовой пояс проверки')
        if self.read_error and self.digest is not None:
            raise ValueError('Ошибка чтения не может подтверждать хэш')
        return self


class ScanPayload(BaseModel):
    run_uid: str = Field(min_length=1, max_length=64)
    sequence: int = Field(ge=1, le=1_000_000_000)
    catalog_version: str = Field(pattern=r'^[0-9a-f]{64}$')
    completed_at: datetime
    observations: list[Observation] = Field(max_length=20000)

    @model_validator(mode='after')
    def valid(self):
        if self.completed_at.tzinfo is None:
            raise ValueError('Нужен часовой пояс завершения')
        ids = [x.object_id for x in self.observations]
        if len(set(ids)) != len(ids):
            raise ValueError('Объекты в сверке не должны повторяться')
        if any(x.checked_at > self.completed_at for x in self.observations):
            raise ValueError('Проверка позже завершения сверки')
        return self


@lru_cache(maxsize=4096)
def _real_dir(directory):
    """Канонический путь каталога. Каталогов на порядки меньше, чем файлов, поэтому результат кэшируется."""
    return os.path.realpath(directory)


def canonical(path):
    """Канонический путь объекта без обращения к диску для каждого компонента пути.

    Каталог разрешается один раз (кэш), сам файл проверяется одним вызовом lstat:
    символическая ссылка разрешается полностью, как и раньше.
    """
    path = os.path.abspath(path)
    head, tail = os.path.split(path)
    candidate = os.path.join(_real_dir(head), tail)
    return os.path.realpath(candidate) if os.path.islink(candidate) else candidate


def inside(path, root):
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def contained(path, root):
    return inside(canonical(path), canonical(root))


def catalog(db, run, objects=None, baselines=None):
    objects = objects if objects is not None else db.scalars(select(ControlObject).order_by(ControlObject.id)).all()
    baselines = baselines if baselines is not None else {b.object_id:b for b in db.scalars(select(Baseline).where(Baseline.is_active.is_(True))).all()}
    items = []
    root_path = canonical(run.root)
    for obj in objects:
        if not inside(canonical(obj.path), root_path):
            continue
        baseline = baselines.get(obj.id)
        items.append(dict(id=obj.id, path=obj.path, baseline_id=baseline.id if baseline else None))
    version = sha256(compact(items).encode()).hexdigest()
    return dict(version=version, objects=items)


def active_run(db, agent_name):
    return db.scalar(select(MonitorRun).where(MonitorRun.agent_name == agent_name, MonitorRun.active.is_(True)))


def gap(db, run, reason, description):
    exists = db.scalar(select(MonitorGap).where(MonitorGap.run_id == run.id, MonitorGap.reason == reason,
                                               MonitorGap.ended_at.is_(None)))
    if not exists:
        run.recovery_after = now()
        db.add(MonitorGap(agent_name=run.agent_name, run_id=run.id, reason=reason,
                          started_at=now(), description=description))
    run.recovery_required = True


def close_gaps(db, run):
    for item in db.scalars(select(MonitorGap).where(MonitorGap.agent_name == run.agent_name,
                                                   MonitorGap.ended_at.is_(None))).all():
        item.ended_at = now()


def run_sequence_complete(db, run):
    count = db.scalar(select(func.count(MonitorScan.id)).where(MonitorScan.run_id == run.id,
                                                               MonitorScan.sequence <= run.head_sequence)) or 0
    return count == run.head_sequence and run.head_sequence > 0


def load_state(db):
    """Читает объекты, эталоны, подтверждения и сигналы один раз на запрос.

    Раньше каждая оценка состояния и приём пакета загружали эти таблицы заново;
    теперь один набор передаётся во все шаги обработки запроса.
    """
    return dict(objects=db.scalars(select(ControlObject).order_by(ControlObject.id)).all(),
                baselines={b.object_id:b for b in db.scalars(select(Baseline).where(Baseline.is_active.is_(True))).all()},
                evidence={v.object_id:v for v in db.scalars(select(ObjectVerification)).all()},
                signals={s.key:s for s in db.scalars(select(MonitorSignal)).all()},
                catalogs={})


def state_catalog(db, run, state):
    if run.id not in state['catalogs']:
        state['catalogs'][run.id] = catalog(db, run, state['objects'], state['baselines'])
    return state['catalogs'][run.id]


def view_context(db, state=None):
    state = state or load_state(db)
    runs = db.scalars(select(MonitorRun).where(MonitorRun.active.is_(True))).all()
    catalogs = {r.id:state_catalog(db, r, state) for r in runs}
    owners = {item['id']:r for r in runs for item in catalogs[r.id]['objects']}
    return runs, {r.id:catalogs[r.id]['version'] for r in runs}, state['baselines'], state['evidence'], owners


def object_view(db, obj, context=None):
    runs, versions, baselines, observations, owners = context or view_context(db)
    evidence = observations.get(obj.id)
    baseline = baselines.get(obj.id)
    owner = owners.get(obj.id)
    quality = 'never_checked'
    if evidence:
        if evidence.read_error:
            quality = 'read_error'
        elif evidence.baseline_id != (baseline.id if baseline else None):
            quality = 'config_changed'
        elif age(evidence.checked_at) > settings.monitor_freshness_seconds:
            quality = 'stale'
        elif owner and age(owner.last_seen_at) > settings.monitor_offline_seconds:
            quality = 'offline'
        elif owner and (evidence.run_id != owner.id or owner.recovery_required):
            quality = 'recovering'
        elif owner:
            expected = versions[owner.id]
            if evidence.catalog_version != expected:
                quality = 'config_changed'
            else:
                quality = 'current'
        else:
            quality = 'current' if evidence.run_id is None else 'recovering'
    # Last known result is preserved even if its freshness is lost.
    result = evidence.result if evidence else obj.status.value
    return dict(id=obj.id, name=obj.name, path=obj.path, owner=obj.owner,
                last_result=result, control_state=quality,
                checked_at=utc(evidence.checked_at) if evidence else None,
                received_at=utc(evidence.received_at) if evidence else None,
                digest=evidence.digest if evidence else None,
                baseline_digest=baseline.digest if baseline else None,
                read_error=evidence.read_error if evidence else None,
                agent_name=owner.agent_name if owner else None,
                run_uid=owner.run_uid if owner else None,
                sequence=evidence.sequence if evidence else None,
                baseline_id=baseline.id if baseline else None)


def record_manual(db, obj, event):
    baseline = active_baseline(db, obj.id)
    evidence = db.get(ObjectVerification, obj.id)
    if not evidence:
        evidence = ObjectVerification(object_id=obj.id)
        db.add(evidence)
    evidence.run_id = None
    evidence.sequence = 0
    evidence.baseline_id = baseline.id if baseline else None
    evidence.checked_at = utc(event.observed_at) or now()
    evidence.received_at = now()
    evidence.digest = event.actual_digest
    evidence.read_error = event.message if event.classification == 'read_error' else None
    evidence.result = obj.status.value
    evidence.catalog_version = 'manual'
    db.flush()


def transition(db, key, value, anomalous, payload, kind, object_id=None, signals=None):
    signal = signals.get(key) if signals is not None else db.get(MonitorSignal, key)
    previous = signal.value if signal else None
    encoded = compact(value)
    if encoded == previous:
        return
    if signal:
        signal.value = encoded
    else:
        signal = MonitorSignal(key=key, value=encoded)
        db.add(signal)
        if signals is not None:
            signals[key] = signal
    if anomalous or (previous and json.loads(previous).get('anomalous')):
        uid = str(uuid.uuid4())
        envelope = dict(notification_id=uid, kind=kind, created_at=now().isoformat(), **payload)
        db.add(Notification(notification_uid=uid, kind=kind, object_id=object_id,
                            payload=compact(envelope), created_at=now(), next_attempt_at=now()))


def evaluate(db, context=None, loaded=None):
    """Evaluate evidence and queue transitions in the caller's transaction. Returns object views."""
    loaded = loaded or load_state(db)
    signals = loaded['signals']
    for run in db.scalars(select(MonitorRun).where(MonitorRun.active.is_(True))).all():
        if age(run.last_seen_at) > settings.monitor_offline_seconds:
            gap(db, run, 'offline', 'Нет актуальной связи; состояние объектов требует подтверждения после восстановления.')
        head = db.scalar(select(MonitorScan).where(MonitorScan.run_id == run.id,
                                                  MonitorScan.sequence == run.head_sequence))
        if head and age(head.observed_at) > settings.monitor_freshness_seconds:
            gap(db, run, 'stale', 'Результаты сверки устарели. Heartbeat не обновляет время проверки файлов.')
        state = 'offline' if age(run.last_seen_at) > settings.monitor_offline_seconds else ('recovering' if run.recovery_required else 'observing')
        bad = state != 'observing'
        transition(db, 'agent:' + run.agent_name, dict(state=state, anomalous=bad), bad,
                   dict(agent_name=run.agent_name, run_uid=run.run_uid, control_state=state),
                   'control_unavailable' if bad else 'control_restored', signals=signals)
    context = context or view_context(db, loaded)
    views = []
    for obj in loaded['objects']:
        view = object_view(db, obj, context)
        views.append(view)
        if not view['checked_at'] and age(obj.created_at) <= settings.monitor_freshness_seconds:
            continue  # initial registration grace; unverified state remains visible
        # Уведомление по файлу — только при изменении результата сравнения с эталоном (новый хэш, удаление,
        # восстановление). Потеря актуальности контроля сообщается одним уведомлением на узел (сигнал agent:*),
        # иначе перерыв связи с узлом порождал бы по сообщению на каждый из тысяч его файлов.
        bad = view['last_result'] != 'trusted'
        value = dict(result=view['last_result'], digest=view['digest'], anomalous=bad)
        transition(db, f'object:{obj.id}', value, bad, dict(object=view),
                   'object_deviation' if bad else 'object_restored', obj.id, signals=signals)
    db.flush()
    return views


def register_run(db, data):
    existing = db.scalar(select(MonitorRun).where(MonitorRun.run_uid == data.run_uid))
    if existing:
        if existing.agent_name != data.agent_name or existing.root != str(Path(data.root).resolve()):
            raise HTTPException(409, 'Идентификатор запуска уже связан с другим агентом или корнем')
        return existing
    root = str(Path(data.root).resolve())
    for other in db.scalars(select(MonitorRun).where(MonitorRun.active.is_(True))).all():
        if other.agent_name != data.agent_name and (contained(root, other.root) or contained(other.root, root)):
            raise HTTPException(409, 'Корни активных агентов пересекаются')
    previous = active_run(db, data.agent_name)
    if previous:
        previous.active = False
    run = MonitorRun(agent_name=data.agent_name, run_uid=data.run_uid, root=root,
                     started_at=now(), last_seen_at=now(), recovery_required=True)
    db.add(run)
    db.flush()
    gap(db, run, 'startup' if not previous else 'restart',
        'Новый запуск требует полной сверки. Неизвестные промежуточные изменения не восстанавливаются из конечного хэша.')
    agent = db.scalar(select(Agent).where(Agent.name == data.agent_name))
    if not agent:
        agent = Agent(name=data.agent_name, host=data.host)
        db.add(agent)
    agent.host = data.host
    agent.last_seen_at = now()
    return run


def ingest_scan(db, payload, state=None):
    state = state or load_state(db)
    run = db.scalar(select(MonitorRun).where(MonitorRun.run_uid == payload.run_uid).with_for_update())
    if not run:
        raise HTTPException(409, 'Сначала зарегистрируйте запуск агента')
    encoded = compact(payload.model_dump(mode='json'))
    fingerprint = sha256(encoded.encode()).hexdigest()
    previous = db.scalar(select(MonitorScan).where(MonitorScan.run_id == run.id,
                                                   MonitorScan.sequence == payload.sequence))
    if previous:
        if previous.payload_hash != fingerprint:
            raise HTTPException(409, 'Номер сверки повторён с другим содержимым')
        return dict(sequence=payload.sequence, stored=True, duplicate=True, outcome=previous.outcome)
    if utc(payload.completed_at) > now() + timedelta(seconds=settings.monitor_clock_tolerance_seconds):
        raise HTTPException(422, 'Время проверки находится в будущем за допустимым пределом')
    objects = state['objects']
    by_id = {o.id:o for o in objects}
    baselines = state['baselines']
    observations = state['evidence']
    current = state_catalog(db, run, state)
    expected = {x['id']: x for x in current['objects']}
    seen = {x.object_id for x in payload.observations}
    complete = seen == set(expected) and payload.catalog_version == current['version']
    errors = sum(bool(x.read_error) for x in payload.observations)
    newer = payload.sequence > run.head_sequence
    promotable = run.active and newer and payload.catalog_version == current['version']
    outcome = 'historical' if not run.active or not newer else ('catalog_changed' if payload.catalog_version != current['version'] else ('partial' if not complete else ('read_error' if errors else 'verified')))
    scan = MonitorScan(run_id=run.id, sequence=payload.sequence, catalog_version=payload.catalog_version,
                       observed_at=payload.completed_at, received_at=now(), complete=complete,
                       errors=errors, outcome=outcome, payload_hash=fingerprint)
    db.add(scan)
    db.flush()
    if run.active:
        run.last_seen_at = now()
        agent = db.scalar(select(Agent).where(Agent.name == run.agent_name))
        if agent:
            agent.last_seen_at = now()
    if newer:
        run.head_sequence = payload.sequence
    if promotable:
        windows = {}
        for request in db.scalars(select(ChangeRequest).where(ChangeRequest.status == 'open').order_by(ChangeRequest.id)).all():
            windows.setdefault(request.object_id, []).append(request)
        latest_times = dict(db.execute(select(IntegrityEvent.object_id, func.max(IntegrityEvent.observed_at)).group_by(IntegrityEvent.object_id)).all())
        lookup = dict(baselines=baselines, windows=windows, latest_times=latest_times)
        after_gap, deviations = bool(run.recovery_required), []
        for observed in payload.observations:
            if observed.object_id not in expected:
                continue
            obj = by_id[observed.object_id]
            baseline_id = expected[obj.id]['baseline_id']
            old = observations.get(obj.id)
            if old and utc(observed.checked_at) < utc(old.checked_at):
                continue
            error = observed.read_error
            result = ('no_baseline' if baseline_id is None else
                      'deleted' if observed.digest is None else
                      'trusted' if observed.digest == baselines[obj.id].digest else 'changed')
            if error:
                result = old.result if old else obj.status.value
            changed = not old or (old.digest, old.read_error, old.result, old.baseline_id) != (observed.digest, error, result, baseline_id)
            if changed:
                event = check_object(db, obj, EventType.check, observed.digest, from_agent=True,
                                     observed_at=observed.checked_at, read_error=error,
                                     event_uid=f'mon-{scan.id}-{obj.id}', commit=False, lookup=lookup)
                if event.classification in {'unauthorized', 'authorized_pending'}:
                    deviations.append((event, obj))
            if not old:
                old = ObjectVerification(object_id=obj.id)
                db.add(old)
                observations[obj.id] = old
            old.run_id = run.id
            old.sequence = payload.sequence
            old.baseline_id = baseline_id
            old.checked_at = observed.checked_at
            old.received_at = now()
            old.digest = observed.digest
            old.read_error = error
            old.result = result
            old.catalog_version = payload.catalog_version
        db.flush()
        score_deviations(db, deviations, after_gap)
    db.flush()
    if run.active:
        if not run_sequence_complete(db, run):
            gap(db, run, 'sequence', 'Есть недостающие номера сверок; поздние сообщения не считаются свежими проверками.')
        if outcome in {'partial', 'read_error', 'catalog_changed'}:
            gap(db, run, outcome, 'Сверка не подтвердила весь актуальный набор объектов без ошибок.')
        head = db.scalar(select(MonitorScan).where(MonitorScan.run_id == run.id,
                                                  MonitorScan.sequence == run.head_sequence))
        verifications = [observations.get(oid) for oid in expected]
        proven = (head and head.complete and not head.errors and head.catalog_version == current['version']
                  and run_sequence_complete(db, run) and age(head.observed_at) <= settings.monitor_freshness_seconds
                  and all(v and v.run_id == run.id and v.sequence == head.sequence and not v.read_error
                          and age(v.checked_at) <= settings.monitor_freshness_seconds
                          and (not run.recovery_after or utc(v.checked_at) >= utc(run.recovery_after)) for v in verifications))
        if proven:
            run.recovery_required = False
            close_gaps(db, run)
        else:
            run.recovery_required = True
    evaluate(db, loaded=state)
    return dict(sequence=payload.sequence, stored=True, duplicate=False, outcome=outcome,
                recovery_required=run.recovery_required)


def score_deviations(db, deviations, after_gap):
    """Оценивает обнаруженные отклонения моделью Isolation Forest. Результат сравнения с эталоном не меняется."""
    if not deviations or not settings.anomaly_scoring_enabled or anomaly.load_model()[0] is None:
        return
    ids = [obj.id for _, obj in deviations]
    since = now() - timedelta(days=30)
    current = {event.id for event, _ in deviations}
    history = {}
    for start in range(0, len(ids), 500):  # ограничение числа параметров запроса
        rows = db.execute(select(IntegrityEvent.object_id, IntegrityEvent.id).where(
            IntegrityEvent.object_id.in_(ids[start:start + 500]), IntegrityEvent.observed_at >= since,
            IntegrityEvent.classification.in_(['unauthorized', 'authorized_pending', 'approved']))).all()
        for object_id, event_id in rows:
            if event_id not in current:
                history[object_id] = history.get(object_id, 0) + 1
    rows = [anomaly.event_features(observed_at=utc(event.observed_at), utc_offset_hours=settings.monitor_utc_offset_hours,
                                   classification=event.classification, deleted=event.actual_digest is None, path=obj.path,
                                   batch=len(deviations), previous_changes=history.get(obj.id, 0), after_gap=after_gap)
            for event, obj in deviations]
    version = anomaly.load_model()[1]['version']
    window_model, window_meta = anomaly.load_window_model()
    in_window = [i for i, (event, _) in enumerate(deviations) if event.classification == 'authorized_pending' and event.change_request_id]
    window_rows = {i: window_features(db, deviations[i][0], deviations[i][1], len(deviations), history.get(deviations[i][1].id, 0), after_gap)
                   for i in in_window} if window_model is not None else {}
    window_scores = dict(zip(window_rows, anomaly.assess_window(list(window_rows.values())) or []))
    for i, ((event, _), features, (score, level)) in enumerate(zip(deviations, rows, anomaly.assess(rows))):
        if i in window_scores:  # изменение по заявке: проверяется моделью окна работ («похоже ли на заявленные работы»)
            (score, level), feats = window_scores[i], dict(zip(anomaly.WINDOW_FEATURES, [round(x, 4) for x in window_rows[i]]))
            db.add(EventRisk(event_id=event.id, score=score, level=level, model_version=window_meta['version'], features=compact(feats)))
        else:
            db.add(EventRisk(event_id=event.id, score=score, level=level, model_version=version,
                             features=compact(dict(zip(anomaly.FEATURES, [round(x, 4) for x in features])))))


def window_features(db, event, obj, batch, previous_changes, after_gap):
    """Признаки изменения по заявке: сравнение с остальными файлами той же заявки и с окном работ."""
    request = db.get(ChangeRequest, event.change_request_id)
    group = db.scalars(select(ChangeRequest).where(ChangeRequest.title == request.title,
                                                   ChangeRequest.window_start == request.window_start)).all()
    group_ids, group_objects = [g.id for g in group], {g.object_id for g in group}
    kinds = [anomaly.object_kind(p) for p in db.scalars(select(ControlObject.path).where(ControlObject.id.in_(group_objects))).all()]
    kind = anomaly.object_kind(obj.path)
    mismatch = 1 - (kinds.count(kind) / len(kinds) if kinds else 1)
    seen = db.execute(select(IntegrityEvent.id, IntegrityEvent.object_id, IntegrityEvent.observed_at).where(
        IntegrityEvent.change_request_id.in_(group_ids))).all()
    observed = utc(event.observed_at)
    first = min([utc(t) for _, _, t in seen if t] + [observed])
    repeats = sum(1 for eid, oid, _ in seen if oid == obj.id and eid < event.id)
    coverage = len({oid for _, oid, _ in seen}) / max(1, len(group_objects))
    near = db.scalar(select(func.count()).select_from(IntegrityEvent).where(
        IntegrityEvent.observed_at >= observed - timedelta(minutes=2), IntegrityEvent.observed_at <= observed + timedelta(minutes=2),
        IntegrityEvent.classification == 'unauthorized', IntegrityEvent.object_id.notin_(group_objects))) or 0  # только изменения без заявки
    local = observed.astimezone(timezone(timedelta(hours=settings.monitor_utc_offset_hours)))
    return anomaly.window_feature_vector(
        hour=local.hour + local.minute / 60, weekday=local.weekday(), kind=kind, batch=batch, previous_changes=previous_changes,
        deleted=event.actual_digest is None, after_gap=after_gap, kind_mismatch=mismatch,
        lag_minutes=(observed - first).total_seconds() / 60, repeats=repeats, coverage=coverage, cross=near,
        window_offset_minutes=(observed - utc(request.window_start)).total_seconds() / 60)


def deliveries(db):
    return [dict(id=n.id, notification_id=n.notification_uid, kind=n.kind, object_id=n.object_id,
                 status=n.status, attempts=n.attempts, created_at=utc(n.created_at),
                 delivered_at=utc(n.delivered_at), next_attempt_at=utc(n.next_attempt_at),
                 last_error=n.last_error, payload=json.loads(n.payload))
            for n in db.scalars(select(Notification).order_by(Notification.id.desc())).all()]


def dispatch(db, post=None, limit=50):
    """Only an explicit matching durable-receiver acknowledgement marks delivery successful."""
    if not settings.monitor_receiver_url:
        return 0
    sent = 0
    rows = db.scalars(select(Notification).where(Notification.status != 'delivered',
                     Notification.next_attempt_at <= now()).order_by(Notification.id).limit(limit).with_for_update()).all()
    for item in rows:
        item.attempts += 1
        try:
            sender = post or httpx.post
            response = sender(settings.monitor_receiver_url, json=json.loads(item.payload),
                              headers={'X-Delivery-Key': settings.monitor_receiver_key}, timeout=2)
            response.raise_for_status()
            ack = response.json()
            if ack.get('notification_id') != item.notification_uid or ack.get('stored') is not True:
                raise ValueError('Получатель не подтвердил сохранение идентификатора уведомления')
            item.status = 'delivered'
            item.delivered_at = now()
            item.last_error = None
            sent += 1
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            item.status = 'retry'
            item.last_error = str(exc)[:255]
            item.next_attempt_at = now() + timedelta(seconds=min(60, 2 ** min(item.attempts, 6)))
    db.flush()
    return sent


_stop = threading.Event()
_thread = None
# Транзакции, которые читают и меняют общее состояние контроля (evaluate → commit), выполняются по одной:
# иначе при нескольких агентах два запроса одновременно создают одну и ту же запись monitor_signals.
STATE_LOCK = threading.RLock()


def start_worker():
    global _thread
    if not settings.monitor_worker_enabled or (_thread and _thread.is_alive()):
        return
    _stop.clear()
    def work():
        while not _stop.wait(1):
            try:
                with SessionLocal() as db:
                    with STATE_LOCK:
                        evaluate(db)
                        db.commit()
                    dispatch(db, limit=25)  # до 25 уведомлений за такт (1 с): очередь не копится при тысячах файлов
                    db.commit()
            except Exception as exc:
                # Do not silently convert a database/queue failure into a healthy state.
                print('monitor worker error:', type(exc).__name__, flush=True)
    _thread = threading.Thread(target=work, name='monitor-worker', daemon=True)
    _thread.start()


def stop_worker():
    _stop.set()
    if _thread:
        _thread.join(timeout=4)


def snapshot(db):
    with STATE_LOCK:
        state = load_state(db)
        context = view_context(db, state)
        objects = evaluate(db, context, loaded=state)  # представления объектов считаются один раз
        db.commit()
    agents = []
    for run in db.scalars(select(MonitorRun).where(MonitorRun.active.is_(True))).all():
        count = db.scalar(select(func.count(MonitorScan.id)).where(MonitorScan.run_id == run.id)) or 0
        agents.append(dict(agent_name=run.agent_name, run_uid=run.run_uid, root=run.root,
                           last_seen_at=utc(run.last_seen_at), online=age(run.last_seen_at) <= settings.monitor_offline_seconds,
                           recovery_required=run.recovery_required, sequence=run.head_sequence,
                           received_scans=count, sequence_complete=run_sequence_complete(db, run)))
    gaps = [dict(id=g.id, agent_name=g.agent_name, reason=g.reason, started_at=utc(g.started_at),
                 ended_at=utc(g.ended_at), description=g.description)
            for g in db.scalars(select(MonitorGap).order_by(MonitorGap.id.desc())).all()]
    return dict(generated_at=now(), freshness_seconds=settings.monitor_freshness_seconds,
                offline_seconds=settings.monitor_offline_seconds, objects=objects, agents=agents, gaps=gaps,
                delivery=deliveries(db), receiver_configured=bool(settings.monitor_receiver_url))


def fast_json(data):
    """Сериализация снимка без поэлементного обхода jsonable_encoder (10 000 объектов)."""
    encode = lambda value: value.isoformat() if isinstance(value, datetime) else str(value)
    return Response(json.dumps(data, ensure_ascii=False, default=encode), media_type='application/json')


def install(app):
    @app.post('/api/agent/monitor/start', dependencies=[Depends(agent_auth)])
    def start(data: StartRun, db: Session = Depends(get_db)):
        with STATE_LOCK:
            run = register_run(db, data)
            db.commit()
        return dict(run_uid=run.run_uid, active=run.active, stored=True)

    @app.get('/api/agent/monitor/catalog', dependencies=[Depends(agent_auth)])
    def get_catalog(run_uid: str, db: Session = Depends(get_db)):
        run = db.scalar(select(MonitorRun).where(MonitorRun.run_uid == run_uid))
        if not run:
            raise HTTPException(409, 'Неизвестный запуск агента')
        return catalog(db, run)

    @app.post('/api/agent/monitor/heartbeat', dependencies=[Depends(agent_auth)])
    def pulse(data: dict, db: Session = Depends(get_db)):
        run = db.scalar(select(MonitorRun).where(MonitorRun.run_uid == data.get('run_uid')))
        if not run or not run.active:
            raise HTTPException(409, 'Запуск отсутствует или уже завершён')
        # Evaluate BEFORE renewing heartbeat so a connection returning after a gap cannot hide it.
        with STATE_LOCK:
            evaluate(db)
            run.last_seen_at = now()
            agent = db.scalar(select(Agent).where(Agent.name == run.agent_name))
            agent.last_seen_at = now()
            db.commit()
        return dict(stored=True, recovery_required=run.recovery_required)

    @app.post('/api/agent/monitor/scans', dependencies=[Depends(agent_auth)])
    def receive(data: ScanPayload, db: Session = Depends(get_db)):
        with STATE_LOCK:
            state = load_state(db)
            evaluate(db, loaded=state)  # detect elapsed outages even when there was no background tick
            result = ingest_scan(db, data, state)
            db.commit()
        return result

    @app.get('/api/monitor', dependencies=[Depends(identity)])
    def monitor(db: Session = Depends(get_db)):
        return fast_json(snapshot(db))

    @app.post('/api/demo-receiver')
    def receiver(data: dict, x_delivery_key: str | None = Header(default=None), db: Session = Depends(get_db)):
        if not settings.monitor_demo_receiver_enabled:
            raise HTTPException(404, 'Тестовый приёмник отключён')
        if not x_delivery_key or not compare_digest(x_delivery_key, settings.monitor_receiver_key):
            raise HTTPException(401, 'Недействительный ключ получателя')
        uid = data.get('notification_id')
        if not isinstance(uid, str) or len(uid) > 64 or not uid:
            raise HTTPException(422, 'Нужен идентификатор уведомления')
        receipt = db.get(NotificationReceipt, uid)
        if receipt and receipt.payload != compact(data):
            raise HTTPException(409, 'Идентификатор уведомления повторён с другим содержимым')
        if not receipt:
            db.add(NotificationReceipt(notification_uid=uid, payload=compact(data), stored_at=now()))
            db.commit()
        return dict(notification_id=uid, stored=True)

    @app.get('/api/monitor/receipts', dependencies=[Depends(identity)])
    def receipts(db: Session = Depends(get_db)):
        return [dict(notification_id=r.notification_uid, stored_at=utc(r.stored_at))
                for r in db.scalars(select(NotificationReceipt)).all()]

    @app.get('/api/monitor/report', dependencies=[Depends(identity)])
    def report(format: str = Query('html', pattern='^(html|csv|json)$'), db: Session = Depends(get_db)):
        data = snapshot(db)
        if format == 'json':
            return fast_json(data)
        if format == 'csv':
            out = io.StringIO()
            writer = csv.writer(out, delimiter=';')
            writer.writerow(['Сформирован (UTC)', str(data['generated_at'])])
            writer.writerow(['Срок актуальности, с', data['freshness_seconds']])
            writer.writerow(['ID', 'Объект', 'Путь', 'Последний результат', 'Контроль', 'Проверено (UTC)', 'Получено (UTC)', 'SHA-256', 'Эталон SHA-256'])
            for o in data['objects']:
                writer.writerow([safe(label(o[k]) if k in {'last_result','control_state'} else o[k]) for k in ['id','name','path','last_result','control_state','checked_at','received_at','digest','baseline_digest']])
            writer.writerow([])
            writer.writerow(['История неподтверждённых интервалов', 'Агент', 'Причина', 'Начало', 'Окончание повторной сверки'])
            for g in data['gaps']:
                writer.writerow([g['id'], safe(g['agent_name']), label(g['reason']), str(g['started_at']), str(g['ended_at'])])
            writer.writerow([])
            writer.writerow(['Уведомление', 'Тип', 'Доставка', 'Попыток', 'Доставлено (UTC)'])
            for n in data['delivery']:
                writer.writerow([n['notification_id'], label(n['kind']), label(n['status']), n['attempts'], str(n['delivered_at'])])
            return Response('\ufeff'+out.getvalue(), media_type='text/csv; charset=utf-8', headers={'Content-Disposition':'attachment; filename="monitor.csv"'})
        html = '<h1>Состояние автоматического контроля целостности</h1>'
        html += '<p>Сформирован (UTC): '+escape(str(data['generated_at']))+'</p>'
        html += f'<p>Срок актуальности: {data["freshness_seconds"]} с. Порог связи: {data["offline_seconds"]} с.</p>'
        html += '<p>Совпадение хэша подтверждает наблюдённое состояние. Проверка после перерыва не восстанавливает неизвестную историю.</p>'
        for o in data['objects']:
            html += '<section><h2>'+escape(o['name'])+'</h2>'
            for key, title in [('path','Путь'),('last_result','Последний результат'),('control_state','Состояние контроля'),('checked_at','Фактически проверено (UTC)'),('received_at','Получено (UTC)'),('digest','Наблюдённый SHA-256'),('baseline_digest','Эталонный SHA-256')]:
                html += '<p><b>'+title+':</b> '+escape(label(o[key]) if key in {'last_result','control_state'} else str(o[key]) if o[key] is not None else 'Нет сведений')+'</p>'
            html += '</section>'
        html += '<h2>История неподтверждённых интервалов</h2>'
        for g in data['gaps']:
            html += '<p>'+escape(f'{g["agent_name"]}: {label(g["reason"])}; {g["started_at"]} — {g["ended_at"] or "не завершён"}. {g["description"]}')+'</p>'
        html += '<h2>Доставка уведомлений</h2>'
        for n in data['delivery']:
            html += '<p>'+escape(f'{n["notification_id"]}: {label(n["kind"])}; {label(n["status"])}; попыток: {n["attempts"]}')+'</p>'
        return HTMLResponse('<!doctype html><html lang="ru"><meta charset="utf-8"><title>Контроль целостности</title><style>body{font:14px Arial;max-width:900px;margin:35px auto;padding:0 20px;color:#1b2e48}p{overflow-wrap:anywhere;line-height:1.6}section{border-top:1px solid #ccc;padding:15px 0}@media print{button{display:none}@page{margin:18mm}}</style><button onclick="window.print()">Печать / сохранить PDF</button>'+html+'</html>')


def safe(value):
    text = '' if value is None else str(value)
    return "'"+text if text.startswith(('=','+','-','@','\t','\r')) else text
