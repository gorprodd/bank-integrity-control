"""Обучение модели проверки изменений внутри согласованного окна работ (Isolation Forest).

Изменение по заявке формально разрешено; модель отвечает на вопрос «похоже ли оно на заявленные работы».
Данные синтетические: генератор моделирует заявки (вечерние обновления, дневные настройки, утреннее обслуживание,
срочные исправления) и для каждого изменённого файла считает признаки так же, как сервер модуля.
Обучение — только на штатных работах. Проверочная и контрольная выборки дополнительно содержат
сценарии злоупотребления окном. Порог подбирается на проверочной выборке, итог — на контрольной.

  .venv/bin/python scripts/train_window_model.py
"""
import csv, json, math, sys, time
from datetime import datetime, timezone
from pathlib import Path
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
from app.anomaly import window_feature_vector, WINDOW_FEATURES, feature_vector, load_model, raw_scores  # noqa: E402

SEED = 20261117
OUT = ROOT / 'output' / 'ml' / '20261117-window'
MODEL_DIR = ROOT / 'backend' / 'app' / 'ml'


def clip(v, lo, hi): return float(min(hi, max(lo, v)))


def request(rng, kind):
    """Штатная заявка: список изменённых файлов с контекстом (как его видит сервер)."""
    rows = []
    if kind == 'release':  # вечернее обновление, 20–200 файлов, одной-тремя волнами
        # обновления: 60 % вечером, 40 % днём
        n = int(rng.integers(20, 201)); start = clip(rng.normal(21, 1), 19, 23.3) if rng.random() < .6 else rng.uniform(10, 17); wd = int(rng.integers(0, 5)) if rng.random() < .95 else int(rng.integers(5, 7))
        b = rng.uniform(.3, .6); c = rng.uniform(.3, 1 - b)
        kinds = rng.choice(['binary', 'config', 'script'], size=n, p=[b, c, 1 - b - c])
        waves = rng.choice([0, 1, 2], size=n, p=[.7, .2, .1]); step = rng.uniform(.2, 2)
        for i in range(n):
            w = waves[i]; batch = int((waves == w).sum()); done = int((waves <= w).sum())
            rows.append(dict(hour=start + w * step / 60, weekday=wd, kind=kinds[i], batch=batch, previous_changes=int(rng.poisson(1)),
                             deleted=rng.random() < .02, after_gap=rng.random() < .01, kinds=kinds, lag_minutes=w * step + rng.uniform(0, .3),
                             repeats=1 if rng.random() < .02 else 0, coverage=done / n, cross=int(rng.integers(1, 3)) if rng.random() < .05 else 0))
    elif kind == 'tuning':  # дневная настройка, 1–10 конфигураций по одной
        n = int(rng.integers(1, 11)); start = rng.uniform(9.5, 17); wd = int(rng.integers(0, 5))
        kinds = rng.choice(['config', 'script'], size=n, p=[.85, .15]); t = 0.0
        at_once = rng.random() < .5  # половина настроек применяется пачкой, половина — по одному файлу
        together = n if at_once else int(rng.integers(1, 3))
        for i in range(n):
            t += (rng.uniform(0, .3) if at_once else rng.uniform(0, 15)) if i else 0
            rows.append(dict(hour=start + t / 60, weekday=wd, kind=kinds[i], batch=together, previous_changes=int(rng.poisson(2)),
                             deleted=rng.random() < .01, after_gap=rng.random() < .01, kinds=kinds, lag_minutes=t,
                             repeats=int(rng.choice([0, 1, 2], p=[.82, .15, .03])), coverage=1.0 if at_once else (i + 1) / n, cross=0))
    elif kind == 'housekeeping':  # регламентные сценарии ранним утром
        n = int(rng.integers(2, 16)); start = clip(rng.normal(6, .5), 4.5, 7.3); wd = int(rng.integers(0, 7))
        kinds = rng.choice(['script', 'config'], size=n, p=[.8, .2]); t = 0.0
        for i in range(n):
            t += rng.uniform(0, 3) if i else 0
            rows.append(dict(hour=start + t / 60, weekday=wd, kind=kinds[i], batch=int(rng.integers(1, 6)), previous_changes=int(rng.poisson(4)),
                             deleted=rng.random() < .03, after_gap=rng.random() < .01, kinds=kinds, lag_minutes=t, repeats=0, coverage=(i + 1) / n, cross=0))
    else:  # срочное исправление, 1–3 файла
        n = int(rng.integers(1, 4)); start = rng.uniform(8, 23); wd = int(rng.integers(0, 7))
        kinds = rng.choice(['config', 'binary', 'script'], size=n, p=[.5, .3, .2])
        for i in range(n):
            rows.append(dict(hour=start, weekday=wd, kind=kinds[i], batch=n, previous_changes=int(rng.poisson(1)),
                             deleted=rng.random() < .02, after_gap=rng.random() < .02, kinds=kinds, lag_minutes=rng.uniform(0, 10),
                             repeats=1 if rng.random() < .1 else 0, coverage=(i + 1) / n, cross=0))
    opened = start - rng.uniform(0, 30) / 60  # окно открыто за 0–30 мин до начала работ
    for r in rows:
        r['kind_mismatch'] = 1 - float((r.pop('kinds') == r['kind']).mean())
        r['window_offset_minutes'] = (r['hour'] - opened) * 60
        r['hour'] %= 24
    return rows


NORMAL_MIX = (['release', 'tuning', 'housekeeping', 'urgent'], [.45, .35, .12, .08])


def normal_rows(rng, count, scenario=True):
    out = []
    while len(out) < count:
        k = rng.choice(NORMAL_MIX[0], p=NORMAL_MIX[1]); rs = request(rng, k)
        # из крупной заявки берём не все файлы, чтобы обновления не заполнили выборку
        for r in (rng.choice(rs, size=min(len(rs), 8), replace=False) if len(rs) > 8 else rs):
            out.append(dict(r, scenario=k, label=0))
    return out[:count]


# ---------------------------------------------------------------- злоупотребление окном (только проверка)
def abuse(rng, name):
    if name == 'binary_in_config_request':  # в заявке на настройку конфигураций подменена библиотека
        base = request(rng, 'tuning'); r = dict(base[int(rng.integers(len(base)))])
        lag = rng.uniform(0, 120)
        r.update(kind='binary', kind_mismatch=1.0, batch=1, repeats=0, coverage=rng.uniform(0, .5), lag_minutes=lag,
                 window_offset_minutes=r['window_offset_minutes'] + lag, hour=(r['hour'] + lag / 60) % 24)
    elif name == 'delete_in_update':  # при обновлении удалён файл (сокрытие следов)
        base = request(rng, rng.choice(['release', 'tuning'])); r = dict(base[int(rng.integers(len(base)))]); r.update(deleted=True)
    elif name == 'after_gap_in_window':  # в окне остановили контроль и изменили файл
        base = request(rng, rng.choice(['release', 'tuning'])); r = dict(base[int(rng.integers(len(base)))]); r.update(after_gap=True)
    elif name == 'late_single':  # одиночная правка через часы после основной волны
        base = request(rng, 'release'); r = dict(base[int(rng.integers(len(base)))]); lag = rng.uniform(60, 240)
        r.update(lag_minutes=lag, hour=(r['hour'] + lag / 60) % 24, batch=1, coverage=1.0, repeats=int(rng.integers(0, 2)),
                 window_offset_minutes=r['window_offset_minutes'] + lag)
    elif name == 'repeat_edit':  # файл обновления повторно «подправлен»
        base = request(rng, 'release'); r = dict(base[int(rng.integers(len(base)))])
        lag = rng.uniform(15, 150)
        r.update(repeats=int(rng.integers(1, 4)), batch=1, lag_minutes=lag, kind=rng.choice(['binary', 'config']),
                 window_offset_minutes=r['window_offset_minutes'] + lag, hour=(r['hour'] + lag / 60) % 24)
    elif name == 'night_work':  # работы по вечерней заявке идут глубокой ночью
        base = request(rng, 'release'); r = dict(base[int(rng.integers(len(base)))]); h = rng.uniform(0.5, 4.5)
        r.update(window_offset_minutes=r['window_offset_minutes'] + ((h - r['hour']) % 24) * 60, hour=h, batch=int(rng.integers(1, 4)))
    else:  # cross_system: в окне одной системы — изменения на других серверах
        base = request(rng, rng.choice(['release', 'tuning'])); r = dict(base[int(rng.integers(len(base)))]); r.update(cross=int(rng.integers(5, 60)))
    return dict(r, scenario=name, label=1)


ABUSE = ['binary_in_config_request', 'delete_in_update', 'after_gap_in_window', 'late_single', 'repeat_edit', 'night_work', 'cross_system']


def X(rows):
    return np.array([window_feature_vector(**{k: r[k] for k in ('hour', 'weekday', 'kind', 'batch', 'previous_changes', 'deleted', 'after_gap',
                                                                 'kind_mismatch', 'lag_minutes', 'repeats', 'coverage', 'cross', 'window_offset_minutes')}) for r in rows])


def metrics(labels, flags):
    l, f = np.asarray(labels, bool), np.asarray(flags, bool)
    tp, fp, fn, tn = int((l & f).sum()), int((~l & f).sum()), int((l & ~f).sum()), int((~l & ~f).sum())
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=p, recall=r, f1=2 * p * r / (p + r) if p + r else 0.0)


def main():
    from sklearn.ensemble import IsolationForest
    import joblib
    rng = np.random.default_rng(SEED)
    train = normal_rows(rng, 6000)
    valid = normal_rows(rng, 1500) + [abuse(rng, ABUSE[i % len(ABUSE)]) for i in range(147)]
    test = normal_rows(rng, 3000) + [abuse(rng, ABUSE[i % len(ABUSE)]) for i in range(301)]
    Xtr, Xva, Xte = X(train), X(valid), X(test)
    yva, yte = [r['label'] for r in valid], [r['label'] for r in test]
    search, best = [], None
    for ms in (1024, 2048, 4096):
        for mf in (.5, .75, 1.0):
            t = time.perf_counter(); m = IsolationForest(n_estimators=300, max_samples=ms, max_features=mf, random_state=SEED).fit(Xtr); fit = time.perf_counter() - t
            sv = -m.score_samples(Xva)
            thr = max(np.unique(sv), key=lambda th: (metrics(yva, sv >= th)['f1'], th))
            f1 = metrics(yva, sv >= thr)['f1']; search.append(dict(max_samples=ms, max_features=mf, threshold=float(thr), f1=f1, fit_seconds=fit))
            if best is None or f1 > best[0]: best = (f1, m, float(thr), ms, mf)
    _, model, thr, ms, mf = best
    s_tr, s_te = -model.score_samples(Xtr), -model.score_samples(Xte)
    low, high = float(np.percentile(s_tr, 1)), float(np.percentile(np.concatenate([s_tr, -model.score_samples(Xva)]), 99.9))
    flags = s_te >= thr
    result = metrics(yte, flags)
    rule = metrics(yte, [r['deleted'] or r['after_gap'] for r in test])  # простое правило: «удаление или после перерыва»
    # прежняя модель (без признаков заявки) на тех же изменениях в окне
    old, old_meta = load_model()
    old_flags = None
    if old is not None:
        rows_old = [feature_vector(hour=r['hour'], weekday=r['weekday'], in_window=True, kind=r['kind'], batch=r['batch'],
                                   previous_changes=r['previous_changes'], deleted=r['deleted'], after_gap=r['after_gap']) for r in test]
        old_flags = np.array(raw_scores(old, rows_old)) >= old_meta['threshold']
    by = {}
    for r, f, of in zip(test, flags, old_flags if old_flags is not None else [None] * len(test)):
        it = by.setdefault(r['scenario'], dict(label=r['label'], total=0, flagged=0, flagged_old=0))
        it['total'] += 1; it['flagged'] += int(f); it['flagged_old'] += int(bool(of))
    meta = dict(version='window-' + datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S'), algorithm='IsolationForest', library='scikit-learn',
                seed=SEED, features=WINDOW_FEATURES, parameters=dict(n_estimators=300, max_samples=ms, max_features=mf),
                threshold=thr, score_low=low, score_high=high, trained_at=datetime.now(timezone.utc).isoformat(), scope='change_window')
    MODEL_DIR.mkdir(parents=True, exist_ok=True); OUT.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_DIR / 'window_model.joblib')
    (MODEL_DIR / 'window_model.json').write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding='utf8')
    report = dict(meta=meta, sizes=dict(train=len(train), validation=len(valid), test=len(test), test_anomalies=sum(yte)), search=search,
                  validation=metrics(yva, -model.score_samples(Xva) >= thr), test=result, rule_delete_or_gap=rule,
                  old_model=metrics(yte, old_flags) if old_flags is not None else None, by_scenario=by)
    (OUT / 'metrics.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf8')
    for name, rows, sc in [('train', train, s_tr), ('test', test, s_te)]:
        with (OUT / f'{name}.csv').open('w', encoding='utf-8-sig', newline='') as fh:
            keys = ['scenario', 'label', 'hour', 'weekday', 'kind', 'batch', 'previous_changes', 'deleted', 'after_gap', 'kind_mismatch', 'lag_minutes', 'repeats', 'coverage', 'cross', 'window_offset_minutes', 'score']
            w = csv.DictWriter(fh, fieldnames=keys); w.writeheader()
            for r, s in zip(rows, sc): w.writerow({**{k: r.get(k) for k in keys[:-1]}, 'score': round(float(s), 5)})
    print(json.dumps(dict(best=dict(max_samples=ms, max_features=mf, threshold=thr), test=result, rule=rule, old=report['old_model'],
                          by_scenario=by), ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
