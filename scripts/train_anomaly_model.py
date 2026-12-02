"""Обучение и проверка модели оценки подозрительности событий изменения (Isolation Forest).

Размеченных данных об инцидентах банка нет, поэтому выборки формируются программным
генератором по модели регламента сопровождения (см. PROFILES и ATTACKS ниже):
  - обучающая выборка содержит только штатные изменения (обучение без учителя);
  - валидационная выборка (штатные + аномальные) используется только для выбора порога;
  - контрольная выборка (штатные + аномальные) используется только для итоговых метрик.
Запуск из каталога модуля: python3 scripts/train_anomaly_model.py [каталог_результатов]
"""
import csv, json, sys, time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
import joblib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app.anomaly import FEATURES, MODEL_DIR, feature_vector, raw_scores

SEED = 20261112
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / 'output' / 'ml' / datetime.now().strftime('%Y%m%d-%H%M%S')
OUT.mkdir(parents=True, exist_ok=True)
rng = np.random.default_rng(SEED)

def pick(options):
    names, weights = zip(*options.items())
    return names[rng.choice(len(names), p=np.array(weights) / sum(weights))]
def weekday(weekend_share):
    return int(rng.integers(5, 7)) if rng.random() < weekend_share else int(rng.integers(0, 5))
def clip(value, low, high):
    return float(min(high, max(low, value)))

# ---- Штатные изменения: что считается нормой по регламенту сопровождения ----
def release():      # установка обновлений в вечернее окно обслуживания
    return dict(hour=clip(rng.normal(21, 1), 19, 23.99), weekday=weekday(0.03), in_window=rng.random() < 0.97,
                kind=pick({'binary': 60, 'script': 25, 'config': 15}), batch=int(clip(rng.lognormal(4.8, 0.7), 20, 600)),
                previous_changes=int(rng.poisson(3)), deleted=rng.random() < 0.04, after_gap=rng.random() < 0.03)
def tuning():       # плановая настройка конфигураций в рабочее время
    return dict(hour=float(rng.uniform(9.5, 18)), weekday=weekday(0.0), in_window=rng.random() < 0.90,
                kind=pick({'config': 85, 'script': 15}), batch=int(rng.integers(1, 5)),
                previous_changes=int(rng.poisson(2)), deleted=rng.random() < 0.02, after_gap=rng.random() < 0.02)
def urgent():       # срочное исправление
    return dict(hour=float(rng.uniform(8, 23)), weekday=weekday(0.25), in_window=rng.random() < 0.85,
                kind=pick({'config': 40, 'script': 30, 'binary': 30}), batch=int(rng.integers(1, 13)),
                previous_changes=int(rng.poisson(4)), deleted=rng.random() < 0.03, after_gap=rng.random() < 0.10)
def housekeeping(): # регламентные служебные сценарии ранним утром
    return dict(hour=clip(rng.normal(6, 0.5), 4.5, 7.5), weekday=weekday(0.28), in_window=rng.random() < 0.95,
                kind=pick({'script': 70, 'config': 30}), batch=int(rng.integers(5, 31)),
                previous_changes=int(rng.poisson(8)), deleted=rng.random() < 0.10, after_gap=rng.random() < 0.02)
PROFILES = {release: 45, tuning: 35, urgent: 12, housekeeping: 8}

# ---- Аномальные изменения: сценарии нарушителя из первой главы ----
def night_config():  # ночная подмена конфигурации
    return dict(hour=float(rng.uniform(0, 5)), weekday=weekday(0.3), in_window=rng.random() < 0.10, kind='config',
                batch=int(rng.integers(1, 3)), previous_changes=int(rng.integers(0, 2)), deleted=False, after_gap=rng.random() < 0.10)
def binary_swap():   # подмена исполняемого файла или библиотеки вне окна обслуживания
    night = rng.random() < 0.6
    return dict(hour=float(rng.uniform(0, 6)) if night else float(rng.uniform(10, 17)), weekday=weekday(0.2 if night else 1.0),
                in_window=rng.random() < 0.15, kind='binary', batch=int(rng.integers(1, 4)), previous_changes=0,
                deleted=False, after_gap=rng.random() < 0.10)
def removal():       # удаление файла для сокрытия следов
    return dict(hour=float(rng.uniform(0, 24)), weekday=weekday(0.3), in_window=rng.random() < 0.20,
                kind=pick({'config': 50, 'script': 50}), batch=int(rng.integers(1, 6)),
                previous_changes=int(rng.integers(0, 2)), deleted=True, after_gap=rng.random() < 0.10)
def during_gap():    # изменение, внесённое во время перерыва наблюдения
    return dict(hour=float(rng.uniform(0, 24)), weekday=weekday(0.3), in_window=rng.random() < 0.15,
                kind=pick({'config': 40, 'script': 20, 'binary': 40}), batch=int(rng.integers(1, 5)),
                previous_changes=int(rng.integers(0, 2)), deleted=rng.random() < 0.1, after_gap=True)
def mass_change():   # массовое изменение файлов (вредоносное шифрование)
    return dict(hour=float(rng.uniform(0, 24)), weekday=weekday(0.3), in_window=rng.random() < 0.10,
                kind=pick({'config': 40, 'script': 20, 'binary': 40}), batch=int(rng.integers(800, 8001)),
                previous_changes=int(rng.poisson(2)), deleted=rng.random() < 0.20, after_gap=rng.random() < 0.05)
def insider():       # внутренний нарушитель в рабочее время — наиболее похож на штатную настройку
    return dict(hour=float(rng.uniform(9, 18)), weekday=weekday(0.0), in_window=rng.random() < 0.30,
                kind=pick({'config': 60, 'binary': 40}), batch=int(rng.integers(1, 3)), previous_changes=0,
                deleted=False, after_gap=False)
ATTACKS = {night_config: 1, binary_swap: 1, removal: 1, during_gap: 1, mass_change: 1, insider: 1}

def sample(generators, count, label):
    rows = []
    for _ in range(count):
        maker = pick(generators); raw = maker()
        rows.append(dict(scenario=maker.__name__, label=label, **raw))
    return rows
def matrix(rows):
    return np.array([feature_vector(**{k: r[k] for k in ('hour', 'weekday', 'in_window', 'kind', 'batch', 'previous_changes', 'deleted', 'after_gap')}) for r in rows])
def metrics(labels, flags):
    labels, flags = np.asarray(labels, bool), np.asarray(flags, bool)
    tp, fp, fn, tn = int((labels & flags).sum()), int((~labels & flags).sum()), int((labels & ~flags).sum()), int((~labels & ~flags).sum())
    pr = tp / (tp + fp) if tp + fp else 0.0; tpr = tp / (tp + fn) if tp + fn else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=pr, recall=tpr, f1=2 * pr * tpr / (pr + tpr) if pr + tpr else 0.0)
def save(name, rows):
    with (OUT / name).open('w', encoding='utf-8-sig', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

train = sample(PROFILES, 6000, 0)
valid = sample(PROFILES, 1500, 0) + sample(ATTACKS, 150, 1)
test = sample(PROFILES, 3000, 0) + sample(ATTACKS, 300, 1)
for name, rows in (('train.csv', train), ('validation.csv', valid), ('test.csv', test)): save(name, rows)

# Параметры леса и порог подбираются на валидационной выборке по максимуму F1-меры;
# контрольная выборка в подборе не участвует.
valid_labels = [r['label'] for r in valid]
X_train, X_valid = matrix(train), matrix(valid)
search = []
for max_samples in (128, 256, 512, 1024):
    for max_features in (0.5, 0.75, 1.0):
        started = time.perf_counter()
        candidate = IsolationForest(n_estimators=200, max_samples=max_samples, max_features=max_features,
                                    contamination='auto', random_state=SEED, n_jobs=1).fit(X_train)
        seconds = time.perf_counter() - started
        scores_train, scores_valid = np.array(raw_scores(candidate, X_train)), np.array(raw_scores(candidate, X_valid))
        thresholds = np.unique(np.quantile(scores_train, np.linspace(0.80, 0.999, 200)))
        threshold = max(thresholds, key=lambda t: (metrics(valid_labels, scores_valid >= t)['f1'], t))
        search.append(dict(max_samples=max_samples, max_features=max_features, threshold=float(threshold), fit_seconds=seconds,
                           f1=metrics(valid_labels, scores_valid >= threshold)['f1'], model=candidate))
chosen = max(search, key=lambda item: item['f1'])
model, best, fit_seconds = chosen['model'], chosen['threshold'], chosen['fit_seconds']
train_scores, valid_scores = np.array(raw_scores(model, X_train)), np.array(raw_scores(model, X_valid))
started = time.perf_counter(); test_scores = np.array(raw_scores(model, matrix(test))); score_seconds = time.perf_counter() - started
test_labels = [r['label'] for r in test]
result = metrics(test_labels, test_scores >= best)
rule = metrics(test_labels, [not r['in_window'] for r in test])  # простое правило «нет согласованного окна — подозрительно»
by_scenario = {}
for row, flag in zip(test, test_scores >= best):
    item = by_scenario.setdefault(row['scenario'], dict(label=row['label'], total=0, flagged=0)); item['total'] += 1; item['flagged'] += int(flag)
version = 'iforest-' + datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
meta = dict(version=version, algorithm='IsolationForest', library='scikit-learn', seed=SEED, features=FEATURES,
            parameters=dict(n_estimators=200, max_samples=chosen['max_samples'], max_features=chosen['max_features'], contamination='auto'),
            threshold=float(best), score_low=float(np.quantile(train_scores, 0.01)), score_high=float(max(valid_scores.max(), train_scores.max())),
            trained_at=datetime.now(timezone.utc).isoformat())
report = dict(meta=meta, sizes=dict(train=len(train), validation=len(valid), test=len(test), test_anomalies=sum(test_labels)),
              search=[{k: v for k, v in item.items() if k != 'model'} for item in search],
              fit_seconds=fit_seconds, score_seconds_test=score_seconds, score_ms_per_event=1000 * score_seconds / len(test),
              validation=metrics(valid_labels, valid_scores >= best), test=result, rule_without_window=rule, by_scenario=by_scenario)
MODEL_DIR.mkdir(exist_ok=True)
joblib.dump(model, MODEL_DIR / 'anomaly_model.joblib', compress=3)
(MODEL_DIR / 'anomaly_model.json').write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding='utf8')
(OUT / 'metrics.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf8')
with (OUT / 'test_scores.csv').open('w', encoding='utf-8-sig', newline='') as f:
    w = csv.writer(f); w.writerow(['scenario', 'label', 'score', 'flagged'])
    for row, score in zip(test, test_scores): w.writerow([row['scenario'], row['label'], f'{score:.5f}', int(score >= best)])
print(json.dumps(report, ensure_ascii=False, indent=2))
