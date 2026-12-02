"""Данные для статистики и раздела машинного обучения в интерфейсе (только чтение).

Всё берётся из базы и файлов модели: журнал событий, оценки модели (event_risks),
метаданные модели и протокол её проверки (output/ml/*/metrics.json). Ничего не досчитывается «для красоты».
"""
import json
from pathlib import Path

from fastapi import Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import identity
from .database import get_db
from .models import ControlObject, EventRisk, IntegrityEvent
from . import anomaly

ROOT = Path(__file__).resolve().parents[2]


def utc(value):
    if value is None:
        return None
    return value.isoformat() if value.tzinfo else value.isoformat() + '+00:00'


def model_info():
    model, meta = anomaly.load_model()
    if meta is None:
        return None
    metrics = None
    for path in sorted((ROOT / 'output' / 'ml').glob('*/metrics.json'), reverse=True):
        data = json.loads(path.read_text(encoding='utf8'))
        if data.get('meta', {}).get('version') == meta['version']:
            metrics = {k: data.get(k) for k in ('sizes', 'validation', 'test', 'rule_without_window', 'by_scenario', 'score_ms_per_event')}
            break
    return dict(version=meta['version'], algorithm=meta['algorithm'], library=meta['library'],
                trained_at=meta['trained_at'], parameters=meta['parameters'],
                threshold_score=round((meta['threshold'] - meta['score_low']) / (meta['score_high'] - meta['score_low']), 4),
                features=[dict(key=k, title=anomaly.FEATURE_TITLES[k]) for k in meta['features']], metrics=metrics)


def window_model_info():
    model, meta = anomaly.load_window_model()
    if meta is None:
        return None
    metrics = None
    for path in sorted((ROOT / 'output' / 'ml').glob('*window*/metrics.json'), reverse=True):
        data = json.loads(path.read_text(encoding='utf8'))
        if data.get('meta', {}).get('version') == meta['version']:
            metrics = {k: data.get(k) for k in ('sizes', 'validation', 'test', 'rule_delete_or_gap', 'old_model', 'by_scenario')}
            break
    return dict(version=meta['version'], algorithm=meta['algorithm'], library=meta['library'], trained_at=meta['trained_at'],
                parameters=meta['parameters'],
                threshold_score=round((meta['threshold'] - meta['score_low']) / (meta['score_high'] - meta['score_low']), 4),
                features=[dict(key=k, title=anomaly.WINDOW_TITLES[k]) for k in meta['features']], metrics=metrics)


def install(app):
    @app.get('/api/insights', dependencies=[Depends(identity)])
    def insights(limit: int = 5000, db: Session = Depends(get_db)):
        rows = db.execute(select(IntegrityEvent, ControlObject.name, ControlObject.path, EventRisk)
                          .join(ControlObject, ControlObject.id == IntegrityEvent.object_id)
                          .outerjoin(EventRisk, EventRisk.event_id == IntegrityEvent.id)
                          .order_by(IntegrityEvent.id.desc()).limit(min(limit, 20000))).all()
        events = []
        for event, name, path, risk in rows:
            events.append(dict(
                id=event.id, object_id=event.object_id, object_name=name, path=path,
                event_type=event.event_type.value, classification=event.classification, message=event.message,
                expected_digest=event.expected_digest, actual_digest=event.actual_digest,
                observed_at=utc(event.observed_at), detected_at=utc(event.detected_at),
                risk_score=risk.score if risk else None, risk_level=risk.level if risk else None,
                features=json.loads(risk.features) if risk else None,
                model_scope='window' if risk and risk.model_version.startswith('window-') else 'general' if risk else None))
        return dict(events=events, model=model_info(), window_model=window_model_info())
