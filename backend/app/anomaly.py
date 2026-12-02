"""Оценка подозрительности событий изменения (машинное обучение без учителя).

Решение о нарушении целостности принимает только сравнение SHA-256 с эталоном.
Модель Isolation Forest не отменяет и не подтверждает нарушение: она упорядочивает
уже обнаруженные отклонения по степени непохожести на штатные изменения
(установка обновлений в окно обслуживания, плановая настройка конфигураций),
чтобы специалист сначала разбирал нетипичные события.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import json
import math
from pathlib import Path

FEATURES = ['hour_sin', 'hour_cos', 'workday', 'in_window', 'object_kind', 'batch_log',
            'previous_changes_log', 'deleted', 'after_gap']
FEATURE_TITLES = {
    'hour_sin': 'Время суток (синус)', 'hour_cos': 'Время суток (косинус)', 'workday': 'Рабочий день',
    'in_window': 'Согласованное окно изменений', 'object_kind': 'Вид объекта',
    'batch_log': 'Число отклонений в сверке (логарифм)',
    'previous_changes_log': 'Изменения объекта за 30 суток (логарифм)',
    'deleted': 'Удаление файла', 'after_gap': 'Сверка после перерыва наблюдения'}
KINDS = {'config': 0, 'script': 1, 'binary': 2, 'other': 3}
_CONFIG = {'.conf', '.cfg', '.ini', '.yaml', '.yml', '.json', '.xml', '.properties', '.toml', '.env', '.dat'}
_SCRIPT = {'.sh', '.py', '.sql', '.pl', '.bat', '.ps1', '.rb', '.js'}
_BINARY = {'', '.so', '.dll', '.exe', '.jar', '.bin', '.war', '.ko', '.dylib', '.a'}
MODEL_DIR = Path(__file__).with_name('ml')


def object_kind(path):
    suffix = Path(path).suffix.lower()
    return 'config' if suffix in _CONFIG else 'script' if suffix in _SCRIPT else 'binary' if suffix in _BINARY else 'other'


def feature_vector(*, hour, weekday, in_window, kind, batch, previous_changes, deleted, after_gap):
    """hour — местное время в часах [0, 24); weekday — 0 (понедельник) … 6 (воскресенье)."""
    angle = 2 * math.pi * (hour % 24) / 24
    return [math.sin(angle), math.cos(angle), 1.0 if weekday < 5 else 0.0, 1.0 if in_window else 0.0,
            float(KINDS.get(kind, KINDS['other'])), math.log1p(max(0, batch)),
            math.log1p(max(0, previous_changes)), 1.0 if deleted else 0.0, 1.0 if after_gap else 0.0]


def event_features(*, observed_at, utc_offset_hours, classification, deleted, path, batch, previous_changes, after_gap):
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=timezone.utc)
    local = observed_at.astimezone(timezone(timedelta(hours=utc_offset_hours)))
    return feature_vector(hour=local.hour + local.minute / 60, weekday=local.weekday(),
                          in_window=classification == 'authorized_pending', kind=object_kind(path), batch=batch,
                          previous_changes=previous_changes, deleted=deleted, after_gap=after_gap)


@lru_cache(maxsize=1)
def load_model():
    """Возвращает (модель, метаданные) или (None, None), если модель не обучена или библиотека недоступна."""
    model_path, meta_path = MODEL_DIR / 'anomaly_model.joblib', MODEL_DIR / 'anomaly_model.json'
    if not model_path.exists() or not meta_path.exists():
        return None, None
    try:
        import joblib
        return joblib.load(model_path), json.loads(meta_path.read_text(encoding='utf8'))
    except Exception as exc:  # отсутствие модели не должно останавливать контроль целостности
        print('anomaly model unavailable:', type(exc).__name__, flush=True)
        return None, None


def raw_scores(model, rows):
    """Чем больше значение, тем сильнее событие отличается от штатных изменений."""
    return [-float(x) for x in model.score_samples(rows)]


def assess(rows):
    """Для строк признаков возвращает список (оценка 0…1, уровень) или None, если модели нет."""
    model, meta = load_model()
    if model is None or not rows:
        return None
    low, high, threshold = meta['score_low'], meta['score_high'], meta['threshold']
    result = []
    for raw in raw_scores(model, rows):
        score = min(1.0, max(0.0, (raw - low) / (high - low)))
        result.append((round(score, 4), 'suspicious' if raw >= threshold else 'typical'))
    return result


# ======================================================================== модель для изменений в согласованном окне
# Изменение по заявке формально разрешено. Модель проверяет, похоже ли оно на заявленные работы.
# Обучается только на штатных работах в окне (обновления, настройки, обслуживание, срочные исправления).
WINDOW_FEATURES = ['hour_sin', 'hour_cos', 'workday', 'object_kind', 'batch_log', 'previous_changes_log', 'deleted', 'after_gap',
                   'kind_mismatch', 'lag_log', 'repeat_log', 'coverage', 'cross_log', 'window_offset_log']
WINDOW_TITLES = {
    **FEATURE_TITLES,
    'kind_mismatch': 'Вид файла нетипичен для заявки (доля файлов заявки другого вида)',
    'lag_log': 'Отрыв от начала работ по заявке, мин (логарифм)',
    'repeat_log': 'Повторные изменения файла в том же окне (логарифм)',
    'coverage': 'Доля файлов заявки, изменённых к этому моменту',
    'cross_log': 'Одновременные изменения без заявки (логарифм)',
    'window_offset_log': 'Время от открытия окна работ, мин (логарифм)'}


def window_feature_vector(*, hour, weekday, kind, batch, previous_changes, deleted, after_gap,
                          kind_mismatch, lag_minutes, repeats, coverage, cross, window_offset_minutes):
    angle = 2 * math.pi * (hour % 24) / 24
    return [math.sin(angle), math.cos(angle), 1.0 if weekday < 5 else 0.0, float(KINDS.get(kind, KINDS['other'])),
            math.log1p(max(0, batch)), math.log1p(max(0, previous_changes)), 1.0 if deleted else 0.0, 1.0 if after_gap else 0.0,
            float(min(1.0, max(0.0, kind_mismatch))), math.log1p(max(0.0, lag_minutes)), math.log1p(max(0, repeats)),
            float(min(1.0, max(0.0, coverage))), math.log1p(max(0, cross)), math.log1p(max(0.0, window_offset_minutes))]


@lru_cache(maxsize=1)
def load_window_model():
    model_path, meta_path = MODEL_DIR / 'window_model.joblib', MODEL_DIR / 'window_model.json'
    if not model_path.exists() or not meta_path.exists():
        return None, None
    try:
        import joblib
        return joblib.load(model_path), json.loads(meta_path.read_text(encoding='utf8'))
    except Exception as exc:
        print('window model unavailable:', type(exc).__name__, flush=True)
        return None, None


def assess_window(rows):
    model, meta = load_window_model()
    if model is None or not rows:
        return None
    low, high, threshold = meta['score_low'], meta['score_high'], meta['threshold']
    return [(round(min(1.0, max(0.0, (raw - low) / (high - low))), 4), 'suspicious' if raw >= threshold else 'typical')
            for raw in raw_scores(model, rows)]
