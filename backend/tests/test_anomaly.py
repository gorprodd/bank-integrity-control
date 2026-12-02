"""Проверки компонента машинного обучения: оценка событий не влияет на результат сравнения с эталоном."""
from datetime import datetime, timezone
import hashlib
import uuid

from app import anomaly
from app.config import settings

HEADERS = {'X-Agent-Key': settings.agent_api_key}


def features(**changes):
    base = dict(hour=21, weekday=2, in_window=True, kind='binary', batch=120, previous_changes=3, deleted=False, after_gap=False)
    return anomaly.feature_vector(**{**base, **changes})


def test_model_is_available_and_describes_features():
    model, meta = anomaly.load_model()
    assert model is not None and meta['algorithm'] == 'IsolationForest'
    assert meta['features'] == anomaly.FEATURES and len(features()) == len(anomaly.FEATURES)


def test_release_in_window_is_typical_and_night_change_is_suspicious():
    release, night = anomaly.assess([features(), features(hour=3, weekday=6, in_window=False, kind='config', batch=1, previous_changes=0)])
    assert release[1] == 'typical' and night[1] == 'suspicious' and night[0] > release[0]


def test_object_kind_by_extension():
    assert anomaly.object_kind('/opt/bank/app.conf') == 'config' and anomaly.object_kind('/opt/bank/run.sh') == 'script'
    assert anomaly.object_kind('/opt/bank/libcore.so') == 'binary' and anomaly.object_kind('/opt/bank/readme.txt') == 'other'


def scan(client, tmp_path, enabled):
    settings.anomaly_scoring_enabled = enabled
    target = tmp_path / 'service.conf'; target.write_bytes(b'log=on\n')
    created = client.post('/api/objects', json=dict(name='Конфигурация', path=str(target), owner='ИБ')).json()
    assert client.post(f"/api/objects/{created['id']}/baseline", json=dict(reason='Первичный эталон')).status_code == 200
    run_uid = str(uuid.uuid4())
    assert client.post('/api/agent/monitor/start', headers=HEADERS, json=dict(agent_name='ml-agent', run_uid=run_uid, root=str(tmp_path))).status_code == 200
    catalog = client.get('/api/agent/monitor/catalog', headers=HEADERS, params=dict(run_uid=run_uid)).json()
    moment = datetime.now(timezone.utc).isoformat()
    payload = dict(run_uid=run_uid, sequence=1, catalog_version=catalog['version'], completed_at=moment,
                   observations=[dict(object_id=created['id'], checked_at=moment, digest=hashlib.sha256(b'log=off\n').hexdigest())])
    answer = client.post('/api/agent/monitor/scans', headers=HEADERS, json=payload)
    assert answer.status_code == 200, answer.text
    events = [e for e in client.get('/api/events').json() if e['classification'] == 'unauthorized']
    state = next(o for o in client.get('/api/monitor').json()['objects'] if o['id'] == created['id'])
    return events, state


def test_deviation_event_receives_score(client, tmp_path):
    try:
        events, state = scan(client, tmp_path, True)
    finally:
        settings.anomaly_scoring_enabled = True
    assert len(events) == 1 and state['last_result'] == 'changed'
    assert events[0]['risk_level'] in {'typical', 'suspicious'} and 0 <= events[0]['risk_score'] <= 1


def test_hash_verdict_does_not_depend_on_model(client, tmp_path):
    try:
        events, state = scan(client, tmp_path, False)
    finally:
        settings.anomaly_scoring_enabled = True
    assert len(events) == 1 and state['last_result'] == 'changed'
    assert events[0]['risk_level'] is None and events[0]['risk_score'] is None


def window(**changes):
    base = dict(hour=21.2, weekday=2, kind='binary', batch=80, previous_changes=1, deleted=False, after_gap=False,
                kind_mismatch=0.5, lag_minutes=1, repeats=0, coverage=0.8, cross=0, window_offset_minutes=15)
    return anomaly.window_feature_vector(**{**base, **changes})


def test_window_model_separates_planned_work_from_abuse_of_window():
    model, meta = anomaly.load_window_model()
    assert model is not None and meta['features'] == anomaly.WINDOW_FEATURES and len(window()) == len(anomaly.WINDOW_FEATURES)
    planned, swapped, late = anomaly.assess_window([
        window(),                                                                       # обычная волна обновления
        window(hour=14, kind='binary', kind_mismatch=1.0, batch=1, coverage=0.2, lag_minutes=40, window_offset_minutes=50),  # библиотека в заявке на конфигурации
        window(hour=1.5, batch=1, lag_minutes=240, repeats=1, coverage=1.0, window_offset_minutes=255)])  # одиночная правка через 4 ч
    assert planned[1] == 'typical' and swapped[1] == 'suspicious' and late[1] == 'suspicious'


def test_change_in_window_is_scored_by_window_model(client, tmp_path):
    target = tmp_path / 'gateway.conf'; target.write_bytes(b'route=a\n')
    created = client.post('/api/objects', json=dict(name='Шлюз', path=str(target), owner='ИБ')).json()
    assert client.post(f"/api/objects/{created['id']}/baseline", json=dict(reason='Первичный эталон')).status_code == 200
    now = datetime.now(timezone.utc)
    from datetime import timedelta
    window_req = dict(object_id=created['id'], title='Плановая настройка шлюза', window_start=(now - timedelta(minutes=5)).isoformat(),
                      window_end=(now + timedelta(hours=1)).isoformat())
    assert client.post('/api/change-requests', json=window_req).status_code == 201
    run_uid = str(uuid.uuid4())
    assert client.post('/api/agent/monitor/start', headers=HEADERS, json=dict(agent_name='ml-window', run_uid=run_uid, root=str(tmp_path))).status_code == 200
    catalog = client.get('/api/agent/monitor/catalog', headers=HEADERS, params=dict(run_uid=run_uid)).json()
    moment = datetime.now(timezone.utc).isoformat()
    payload = dict(run_uid=run_uid, sequence=1, catalog_version=catalog['version'], completed_at=moment,
                   observations=[dict(object_id=created['id'], checked_at=moment, digest=hashlib.sha256(b'route=b\n').hexdigest())])
    assert client.post('/api/agent/monitor/scans', headers=HEADERS, json=payload).status_code == 200
    events = [e for e in client.get('/api/insights').json()['events'] if e['object_id'] == created['id'] and e['classification'] == 'authorized_pending']
    assert len(events) == 1 and events[0]['risk_level'] in {'typical', 'suspicious'}
    assert set(events[0]['features']) == set(anomaly.WINDOW_FEATURES)  # оценено моделью окна работ, а не общей моделью
