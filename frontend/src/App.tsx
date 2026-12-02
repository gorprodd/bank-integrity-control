import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';

// ---------------------------------------------------------------- типы данных API
type User = { name: string; role: string };
type Obj = { id: number; name: string; path: string; owner: string; last_result: string; control_state: string; checked_at: string | null; received_at: string | null; digest: string | null; baseline_digest: string | null; read_error: string | null; agent_name: string | null; sequence: number | null };
type Run = { agent_name: string; run_uid: string; root: string; last_seen_at: string; online: boolean; recovery_required: boolean; sequence: number; received_scans: number; sequence_complete: boolean };
type Gap = { id: number; agent_name: string; reason: string; started_at: string; ended_at: string | null; description: string };
type Delivery = { id: number; notification_id: string; kind: string; object_id: number | null; status: string; attempts: number; created_at: string; delivered_at: string | null; last_error: string | null; payload: unknown };
type Snapshot = { generated_at: string; freshness_seconds: number; offline_seconds: number; objects: Obj[]; agents: Run[]; gaps: Gap[]; delivery: Delivery[]; receiver_configured: boolean };
type Ev = { id: number; object_id: number; object_name: string; path: string; event_type: string; classification: string; message: string; expected_digest: string | null; actual_digest: string | null; kind?: string; observed_at: string | null; detected_at: string; risk_score: number | null; risk_level: string | null; features: Record<string, number> | null; model_scope?: string | null };
type Metrics = { TP: number; FP: number; FN: number; TN: number; precision: number; recall: number; f1: number };
type Model = { version: string; algorithm: string; library: string; trained_at: string; parameters: Record<string, unknown>; threshold_score: number; features: { key: string; title: string }[];
  metrics: { sizes: Record<string, number>; validation: Metrics; test: Metrics; rule_without_window: Metrics; by_scenario: Record<string, { label: number; total: number; flagged: number }>; score_ms_per_event: number } | null } | null;
type Insights = { events: Ev[]; model: Model; window_model: WModel };
type WModel = { version: string; trained_at: string; threshold_score: number; features: { key: string; title: string }[]; parameters: Record<string, unknown>;
  metrics: { sizes: Record<string, number>; test: Metrics; rule_delete_or_gap: Metrics; old_model: Metrics | null; by_scenario: Record<string, { label: number; total: number; flagged: number; flagged_old: number }> } | null } | null;
type Baseline = { id: number; digest: string; is_active: boolean; created_at: string; approved_by: string };

// ---------------------------------------------------------------- словарь и форматирование
const NODE: Record<string, string> = { 'srv-abs-01': 'АБС', 'srv-dbo-01': 'ДБО', 'srv-pay-01': 'Платёжный шлюз', 'srv-db-01': 'СУБД' };
const systemOf = (o: { name: string }) => o.name.includes(' · ') ? o.name.split(' · ')[0] : 'Прочие файлы';
const shortName = (o: { name: string }) => o.name.includes(' · ') ? o.name.split(' · ').slice(1).join(' · ') : o.name;
const parse = (v: string | null) => v ? new Date(/[Zz]$|[+-]\d\d:\d\d$/.test(v) ? v : v + 'Z') : null;
const fmt = (v: string | null) => { const d = parse(v); return d ? d.toLocaleString('ru-RU') : '—'; };
const fmtTime = (v: string | null) => { const d = parse(v); return d ? d.toLocaleTimeString('ru-RU') : '—'; };
function ago(v: string | null, now = Date.now()) {
  const d = parse(v); if (!d) return 'не проверялся';
  const s = Math.max(0, Math.round((now - d.getTime()) / 1000));
  if (s < 60) return s + ' с назад'; if (s < 3600) return Math.round(s / 60) + ' мин назад';
  if (s < 86400) return Math.round(s / 3600) + ' ч назад'; return Math.round(s / 86400) + ' дн назад';
}
const pct = (a: number, b: number) => b ? Math.round(a * 1000 / b) / 10 : 0;
const num = (v: number) => v.toLocaleString('ru-RU');

// единое понятное состояние файла: что с файлом + свежие ли данные
type Tone = 'ok' | 'bad' | 'warn' | 'muted' | 'info' | 'ml';
// статус файла: короткая надпись + что это значит + что делать
type FileStatus = { key: string; label: string; tone: Tone; hint: string; todo: string };
const STATUS: Record<string, FileStatus> = {
  ok: { key: 'ok', label: 'В порядке', tone: 'ok', hint: 'Файл совпадает с утверждённым эталоном: его содержимое не менялось.', todo: 'Ничего делать не нужно.' },
  violation_changed: { key: 'violation', label: 'Нарушение: изменён', tone: 'bad', hint: 'Содержимое файла отличается от утверждённого эталона, а согласованных работ (заявки) по этому файлу нет. Так выглядит несанкционированное изменение.', todo: 'Выяснить, кто и зачем изменил файл. Если изменение законное — администратор утверждает новый эталон. Если нет — файл восстанавливают из дистрибутива, а случай передают в службу ИБ как инцидент.' },
  violation_deleted: { key: 'violation', label: 'Нарушение: удалён', tone: 'bad', hint: 'Файл стоит на контроле, но его нет на сервере. Удаление не согласовано.', todo: 'Выяснить причину удаления, восстановить файл из дистрибутива и передать сведения в службу ИБ.' },
  pending_suspicious: { key: 'pending_suspicious', label: 'По заявке, но подозрительно', tone: 'ml', hint: 'Файл изменён во время согласованных работ по заявке, но модель машинного обучения считает, что изменение не похоже на заявленные работы (например, в заявке на настройку конфигураций изменена библиотека, файл удалён или изменение сделано во время перерыва в контроле). Это может быть злоупотребление окном работ.', todo: 'Не подтверждать сразу. Уточнить у исполнителя работ, зачем изменён именно этот файл. Если всё законно — администратор подтверждает изменение; если нет — файл восстанавливают из дистрибутива и передают случай в службу ИБ.' },
  pending: { key: 'pending', label: 'Ждёт подтверждения администратора', tone: 'info', hint: 'Файл изменён во время согласованных работ по заявке. Это ожидаемое изменение, а не нарушение. Окончательно его подтверждает администратор (роль admin): оператор этого сделать не может.', todo: 'Администратор проверяет, что работы по заявке выполнены правильно, и нажимает «Подтвердить изменение» в карточке файла — новое содержимое становится эталоном.' },
  no_baseline: { key: 'no_baseline', label: 'Нет эталона', tone: 'muted', hint: 'Для файла ещё не утверждён эталон — сравнивать не с чем.', todo: 'Администратор утверждает эталон по проверенному содержимому файла.' },
};
function fileState(o: Obj): FileStatus {
  if (o.last_result === 'changed') return PENDING.has(o.id) ? (SUSPECT.has(o.id) ? STATUS.pending_suspicious : STATUS.pending) : STATUS.violation_changed;
  if (o.last_result === 'deleted') return STATUS.violation_deleted;
  if (o.last_result === 'trusted') return STATUS.ok;
  return STATUS.no_baseline;
}
const STALE_HINT = 'Сервер давно не получал проверку этого файла: агент на сервере не на связи или идёт повторная полная проверка. Показан последний известный результат — сейчас файл может быть уже другим.';
const FRESH: Record<string, [string, string]> = {
  current: ['Данные свежие', 'Последняя проверка выполнена в пределах установленного срока.'],
  stale: ['Данные устарели', 'Проверки давно не было: показанный результат может не отражать текущее состояние.'],
  offline: ['Узел не на связи', 'Агент на узле не выходит на связь. Новых проверок нет.'],
  recovering: ['Ждём полную проверку', 'После перерыва в работе агент должен заново проверить все файлы.'],
  never_checked: ['Ещё не проверялся', 'По файлу нет ни одной подтверждённой проверки.'],
  read_error: ['Ошибка чтения', 'Файл есть, но агент не смог его прочитать.'],
  config_changed: ['Изменены условия', 'Изменился перечень файлов или эталон — нужна новая проверка.'],
};
const isDeviation = (o: Obj) => (o.last_result === 'changed' && !PENDING.has(o.id)) || o.last_result === 'deleted';
let PENDING = new Set<number>();  // файлы, изменённые в согласованном окне (по последнему событию)
let SUSPECT = new Set<number>();  // из них — подозрительные по оценке модели окна работ
const KIND: Record<string, [string, Tone]> = { initial: ['Первая проверка: совпал с эталоном', 'muted'], restored: ['Файл восстановлен', 'ok'], approved: ['Изменение подтверждено', 'ok'], changed: ['Изменён', 'bad'], deleted: ['Удалён', 'bad'] };
const KIND_HINT: Record<string, string> = {
  initial: 'Первая проверка файла после постановки на контроль: содержимое совпало с эталоном. Это не изменение.',
  restored: 'Файл ранее отличался от эталона (был изменён или удалён), а теперь его вернули в исходное состояние: содержимое снова совпадает с утверждённым эталоном. Нарушение закрыто, запись остаётся в истории.',
  approved: 'Изменение по заявке проверено и подтверждено администратором: новое содержимое файла стало эталоном.',
  changed: 'Содержимое файла отличается от утверждённого эталона.',
  deleted: 'Файл пропал с сервера.' };
const whatOf = (e: Ev) => (KIND[e.kind || ''] || [e.message, 'muted'])[0];
const BASIS: Record<string, [string, Tone]> = { unauthorized: ['Без заявки', 'bad'], authorized_pending: ['По заявке', 'info'], approved: ['По заявке, проверено', 'ok'], trusted: ['—', 'muted'], informational: ['Информация', 'muted'] };
const GAP_REASON: Record<string, string> = { startup: 'Первый запуск агента', restart: 'Перезапуск агента', sequence: 'Пропущены результаты проверок', partial: 'Проверены не все файлы', catalog_changed: 'Изменён перечень файлов', offline: 'Узел не на связи', stale: 'Нет свежих проверок' };
const NOTE_KIND: Record<string, string> = { object_deviation: 'Отклонение по файлу', object_restored: 'Файл восстановлен (снова совпадает с эталоном)', control_unavailable: 'Контроль узла нарушен', control_restored: 'Контроль узла восстановлен' };
const NOTE_STATUS: Record<string, [string, Tone]> = { delivered: ['Доставлено', 'ok'], queued: ['В очереди', 'warn'], retry: ['Повторная отправка', 'warn'] };

// причины оценки модели — в словах
function reasons(f: Record<string, number> | null): string[] {
  if (!f) return [];
  const out: string[] = [];
  const hour = ((Math.atan2(f.hour_sin, f.hour_cos) / (2 * Math.PI) * 24) + 24) % 24;
  const win = 'kind_mismatch' in f;  // признаки модели окна работ
  if (win) {
    out.push('изменение по заявке');
    if (f.kind_mismatch >= 0.5) out.push(`вид файла нетипичен для заявки: ${Math.round(f.kind_mismatch * 100)}% файлов заявки другого вида`);
    if (f.coverage < 0.3) out.push('изменён раньше и отдельно от остальных файлов заявки');
    const lag = Math.expm1(f.lag_log); if (lag >= 30) out.push(`через ${Math.round(lag)} мин после начала работ по заявке`);
    const off = Math.expm1(f.window_offset_log); if (off >= 180) out.push(`через ${Math.round(off / 60)} ч после открытия окна работ`);
    const rp = Math.round(Math.expm1(f.repeat_log)); if (rp > 0) out.push(`повторное изменение в том же окне (${rp + 1}-е)`);
    const cr = Math.round(Math.expm1(f.cross_log)); if (cr > 0) out.push(`одновременно ${cr} изменений без заявки`);
  } else if (f.in_window) out.push('в согласованном окне работ'); else out.push('вне согласованного окна работ');
  if (f.deleted) out.push('файл удалён');
  if (f.after_gap) out.push('обнаружено после перерыва в контроле');
  const batch = Math.round(Math.expm1(f.batch_log));
  if (batch >= 10) out.push(`массовое изменение: ${batch} файлов за одну проверку`);
  if (hour < 8 || hour >= 20) out.push(`нерабочее время (≈${Math.floor(hour)}:00)`);
  if (!f.workday) out.push('выходной день');
  const prev = Math.round(Math.expm1(f.previous_changes_log));
  if (prev > 0) out.push(`ранее менялся ${prev} раз за 30 дней`);
  const kind = ['конфигурация', 'сценарий', 'исполняемый файл / библиотека', 'прочее'][f.object_kind] || '';
  if (kind) out.push('вид: ' + kind);
  return out;
}

// ---------------------------------------------------------------- запросы
async function request(path: string, options: RequestInit = {}) {
  const r = await fetch('/api' + path, { ...options, headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + (sessionStorage.getItem('integrity-auth') || ''), ...options.headers } });
  if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(typeof d.detail === 'string' ? d.detail : r.status === 401 ? 'Неверное имя пользователя или пароль.' : 'Не удалось выполнить запрос: ' + r.status); }
  return r;
}
const api = async (path: string, options: RequestInit = {}) => (await request(path, options)).json();
const post = (data: unknown) => ({ method: 'POST', body: JSON.stringify(data) });

// ---------------------------------------------------------------- мелкие компоненты
// всплывающее пояснение: по наведению и по клику; position: fixed, чтобы не обрезалось таблицами и карточками
function Tip({ text, children, className }: { text: string; children: ReactNode; className?: string }) {
  const [pos, setPos] = useState<{ x: number; y: number; up: boolean } | null>(null);
  const ref = useRef<HTMLSpanElement>(null);
  const show = () => { const r = ref.current!.getBoundingClientRect(); const up = r.bottom + 160 > window.innerHeight; setPos({ x: Math.min(Math.max(12, r.left + r.width / 2 - 150), window.innerWidth - 312), y: up ? r.top - 8 : r.bottom + 8, up }); };
  useEffect(() => { if (!pos) return; const hide = () => setPos(null); window.addEventListener('scroll', hide, true); return () => window.removeEventListener('scroll', hide, true); }, [pos]);
  return <span ref={ref} className={'tip-host ' + (className || '')} tabIndex={0} onMouseEnter={show} onMouseLeave={() => setPos(null)} onFocus={show} onBlur={() => setPos(null)} onClick={e => { if (!className?.includes('help')) return; e.stopPropagation(); pos ? setPos(null) : show(); }}>
    {children}{pos && <span className={'tip' + (pos.up ? ' up' : '')} role="tooltip" style={{ left: pos.x, top: pos.y }}>{text}</span>}</span>;
}
const Pill = ({ tone, children, title }: { tone: Tone; children: ReactNode; title?: string }) => title ? <Tip text={title}><span className={'pill ' + tone}>{children}</span></Tip> : <span className={'pill ' + tone}>{children}</span>;
const Help = ({ text }: { text: string }) => <Tip text={text} className="help">?</Tip>;
function Card({ title, hint, children, actions, className }: { title?: string; hint?: string; children: ReactNode; actions?: ReactNode; className?: string }) {
  return <section className={'card ' + (className || '')}>{(title || actions) && <div className="card-head"><h2>{title}{hint && <Help text={hint} />}</h2>{actions}</div>}{children}</section>;
}
function Kpi({ label, value, sub, tone, onClick }: { label: string; value: string; sub?: string; tone?: Tone; onClick?: () => void }) {
  return <button className={'kpi ' + (tone || '')} onClick={onClick} disabled={!onClick}><span>{label}</span><strong>{value}</strong>{sub && <small>{sub}</small>}</button>;
}
function ScoreBar({ score, level, threshold }: { score: number | null; level: string | null; threshold: number }) {
  if (score === null) return <span className="muted small">нет оценки</span>;
  return <div className="score" title={`Оценка ${score.toFixed(2)} при пороге ${threshold.toFixed(2)}`}>
    <div className="score-track"><div className={'score-fill ' + (level === 'suspicious' ? 'ml' : 'calm')} style={{ width: Math.max(3, score * 100) + '%' }} /><i style={{ left: threshold * 100 + '%' }} /></div>
    <span className={level === 'suspicious' ? 'ml-text' : 'muted'}>{level === 'suspicious' ? 'Подозрительное' : 'Похоже на обычное'} · {score.toFixed(2)}</span>
  </div>;
}
function Legend({ items }: { items: [string, string][] }) { return <div className="legend">{items.map(([c, t]) => <span key={t}><i style={{ background: c }} />{t}</span>)}</div>; }

// столбчатая диаграмма с накоплением (SVG)
function StackedBars({ data, series, height = 220, yLabel }: { data: { label: string; values: number[] }[]; series: { name: string; color: string }[]; height?: number; yLabel?: string }) {
  const W = 760, H = height, L = 46, B = 34, T = 26;
  const max = Math.max(1, ...data.map(d => d.values.reduce((a, b) => a + b, 0)));
  const step = Math.pow(10, Math.floor(Math.log10(max))); const top = Math.ceil(max / step) * step;
  const bw = Math.min(70, (W - L - 10) / Math.max(1, data.length));
  const ticks = [0, top / 2, top];
  const every = Math.ceil(data.length / 12);
  return <div className="chart"><svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={yLabel}>
    {ticks.map(t => { const y = T + (H - B - T) * (1 - t / top); return <g key={t}><line x1={L} x2={W - 6} y1={y} y2={y} className="grid" /><text x={L - 8} y={y + 4} textAnchor="end" className="axis">{num(t)}</text></g>; })}
    {data.map((d, i) => { let acc = 0; const x = L + i * bw + bw * 0.15; return <g key={i}><title>{d.label + ': ' + d.values.map((v, k) => series[k].name + ' ' + v).join(', ')}</title>
      {d.values.map((v, k) => { const h = (H - B - T) * v / top; const y = T + (H - B - T) * (1 - (acc + v) / top); acc += v; return v ? <rect key={k} x={x} y={y} width={bw * 0.7} height={h} rx={2} fill={series[k].color} /> : null; })}
      {i % every === 0 && <text x={x + bw * 0.35} y={H - 12} textAnchor="middle" className="axis">{d.label}</text>}</g>; })}
    {yLabel && <text x={L} y={12} className="axis">{yLabel}</text>}
  </svg><Legend items={series.map(s => [s.color, s.name])} /></div>;
}
// горизонтальные полосы с накоплением (по системам)
function HBars({ rows, series }: { rows: { label: string; values: number[]; total: number }[]; series: { name: string; color: string }[] }) {
  return <div className="hbars">{rows.map(r => <div className="hbar" key={r.label}><div className="hbar-label"><strong>{r.label}</strong><small>{num(r.total)} файлов</small></div>
    <div className="hbar-track">{r.values.map((v, k) => v ? <div key={k} style={{ width: Math.max(0.8, v * 100 / r.total) + '%', background: series[k].color }} title={`${series[k].name}: ${v}`} /> : null)}</div>
    <div className="hbar-nums">{r.values.map((v, k) => v ? <span key={k} style={{ color: series[k].color }}>{num(v)}</span> : null)}</div></div>)}
    <Legend items={series.map(s => [s.color, s.name])} /></div>;
}
// кольцевая диаграмма доли
function Donut({ value, total, color, label }: { value: number; total: number; color: string; label: string }) {
  const r = 52, c = 2 * Math.PI * r, p = total ? value / total : 0;
  return <div className="donut"><svg viewBox="0 0 140 140"><circle cx="70" cy="70" r={r} className="donut-bg" /><circle cx="70" cy="70" r={r} fill="none" stroke={color} strokeWidth="16" strokeDasharray={`${c * p} ${c}`} transform="rotate(-90 70 70)" strokeLinecap="round" />
    <text x="70" y="68" textAnchor="middle" className="donut-num">{pct(value, total)}%</text><text x="70" y="88" textAnchor="middle" className="axis">{num(value)} из {num(total)}</text></svg><span>{label}</span></div>;
}
// группировка событий по времени
function timeline(events: Ev[], pick: (e: Ev) => number) {
  const ts = events.map(e => parse(e.observed_at || e.detected_at)!.getTime()).filter(Boolean);
  if (!ts.length) return [];
  const span = Math.max(...ts) - Math.min(...ts);
  const size = span <= 2 * 3600e3 ? 60e3 : span <= 2 * 86400e3 ? 3600e3 : 86400e3;
  const start = Math.floor(Math.min(...ts) / size) * size, end = Math.floor(Math.max(...ts) / size) * size;
  const buckets = new Map<number, number[]>();
  for (let t = start; t <= end; t += size) buckets.set(t, [0, 0, 0]);
  events.forEach(e => { const t = Math.floor(parse(e.observed_at || e.detected_at)!.getTime() / size) * size; const b = buckets.get(t); if (b) b[pick(e)] += 1; });
  return [...buckets.entries()].map(([t, values]) => ({ label: size < 86400e3 ? new Date(t).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }) : new Date(t).toLocaleDateString('ru-RU'), values }));
}

const C = { ok: '#2f9e5b', bad: '#d64545', warn: '#e09a1a', muted: '#9aa7b8', info: '#3b78d8', ml: '#8b3fd1' };
const NAV: [string, string, string][] = [
  ['home', 'Главная', 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z'],
  ['files', 'Файлы', 'M6 2h9l5 5v15H6zM14 2v6h6'],
  ['events', 'События', 'M4 6h16M4 12h16M4 18h10'],
  ['ml', 'Машинное обучение', 'M12 3a4 4 0 0 1 4 4v1a4 4 0 0 1 3 7 4 4 0 0 1-7 4 4 4 0 0 1-7-4 4 4 0 0 1 3-7V7a4 4 0 0 1 4-4zM12 3v18'],
  ['system', 'Серверы и уведомления', 'M3 5h18v6H3zM3 13h18v6H3zM7 8h.01M7 16h.01'],
  ['reports', 'Отчёты', 'M7 3h10v4H7zM5 7h14v10H5zM8 17h8v4H8z'],
  ['help', 'Справка', 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01'],
];
const PAGE_HINT: Record<string, string> = {
  home: 'Сводка по всем узлам: что изменилось, всё ли проверяется вовремя, что разобрать в первую очередь.',
  files: 'Все файлы на контроле. У каждого файла — результат последней проверки и свежесть этих данных.',
  events: 'Журнал обнаруженных изменений. Запись появляется автоматически, когда файл перестаёт совпадать с эталоном.',
  ml: 'Модель проверяет, похожи ли изменения по заявке на заявленные работы, и расставляет нарушения по порядку разбора. Само нарушение определяет сравнение с эталоном.',
  system: 'Серверы банка с агентами контроля, перерывы в контроле и уведомления, отправленные в систему мониторинга безопасности.',
  reports: 'Выгрузка полного состояния контроля для передачи и хранения.',
  help: 'Что означают слова, статусы и показатели в модуле.',
};

// ================================================================ приложение
export default function App() {
  const [user, setUser] = useState<User | null>(null), [login, setLogin] = useState(''), [password, setPassword] = useState('');
  const [data, setData] = useState<Snapshot | null>(null), [ins, setIns] = useState<Insights | null>(null);
  const [page, setPage] = useState('home'), [error, setError] = useState(''), [notice, setNotice] = useState(''), [busy, setBusy] = useState(false), [auto, setAuto] = useState(true);
  const [now, setNow] = useState(Date.now());
  const [fFilter, setFFilter] = useState('all'), [fSystem, setFSystem] = useState(''), [fSearch, setFSearch] = useState(''), [fPage, setFPage] = useState(0);
  const [eFilter, setEFilter] = useState('all'), [eSearch, setESearch] = useState(''), [ePage, setEPage] = useState(0);
  const [selected, setSelected] = useState<Obj | null>(null), [baselines, setBaselines] = useState<Baseline[]>([]);
  const [eventOpen, setEventOpen] = useState<Ev | null>(null), [baselineFor, setBaselineFor] = useState<Obj | null>(null), [addForm, setAddForm] = useState(false);
  const [approveFor, setApproveFor] = useState<Ev | null>(null);
  const inFlight = useRef(false);
  const admin = user?.role === 'admin';

  async function load() { const [m, i] = await Promise.all([api('/monitor'), api('/insights?limit=20000')]); setData(m); setIns(i); setNow(Date.now()); }
  async function run(work: () => Promise<void>) { setBusy(true); setError(''); try { await work(); } catch (e) { setError(e instanceof Error ? e.message : 'Сервер недоступен.'); } finally { setBusy(false); } }
  useEffect(() => { if (sessionStorage.getItem('integrity-auth')) void run(async () => { const u = await api('/session'); await load(); setUser(u); }); }, []);
  useEffect(() => { if (!user || !auto) return; const t = setInterval(() => { if (inFlight.current || document.visibilityState === 'hidden') return; inFlight.current = true; load().catch(e => setError(e.message)).finally(() => { inFlight.current = false; }); }, 5000); return () => clearInterval(t); }, [user, auto]);
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(t); }, []);

  const doLogin = (e: FormEvent) => { e.preventDefault(); void run(async () => { sessionStorage.setItem('integrity-auth', btoa(String.fromCharCode(...new TextEncoder().encode(login + ':' + password)))); try { const u = await api('/session'); await load(); setUser(u); setPassword(''); } catch (err) { sessionStorage.removeItem('integrity-auth'); throw err; } }); };
  const logout = () => { sessionStorage.removeItem('integrity-auth'); setUser(null); setData(null); setIns(null); };
  const go = (p: string) => { window.scrollTo(0, 0); setPage(p); setSelected(null); setEventOpen(null); setNotice(''); setError(''); };
  async function openFile(o: Obj) { setEventOpen(null); setSelected(o); window.scrollTo(0, 0); setBaselines(await api(`/objects/${o.id}/baselines`)); }
  async function report(format: 'html' | 'csv' | 'json') {
    const popup = format === 'html' ? window.open('about:blank', '_blank') : null;
    try { const r = await request('/monitor/report?format=' + format); const url = URL.createObjectURL(await r.blob());
      if (format === 'html' && popup) popup.location.href = url; else { const a = document.createElement('a'); a.href = url; a.download = 'integrity-report.' + format; a.click(); setTimeout(() => URL.revokeObjectURL(url), 60000); }
      setNotice(format === 'html' ? 'Отчёт открыт в новой вкладке. Для PDF выберите в браузере «Печать» → «Сохранить как PDF».' : 'Файл отчёта скачан.');
    } catch (e) { popup?.close(); throw e; }
  }

  // ---------------- производные данные
  const objects = data?.objects || [];
  const events = useMemo(() => { const raw = ins?.events || []; const seen = new Set<number>();
    [...raw].sort((a, b) => a.id - b.id).forEach(e => { const first = !seen.has(e.object_id); seen.add(e.object_id);
      e.kind = e.classification === 'trusted' ? (first ? 'initial' : 'restored') : e.classification === 'approved' ? 'approved' : (e.actual_digest === null || e.event_type === 'deleted') ? 'deleted' : 'changed'; });
    return raw; }, [ins]);
  const thr = ins?.model?.threshold_score ?? 0.5, thrW = ins?.window_model?.threshold_score ?? 0.5;
  const thrOf = (e: Ev) => e.model_scope === 'window' ? thrW : thr;
  const latestEvent = useMemo(() => { const m = new Map<number, Ev>(); events.forEach(e => { if (!m.has(e.object_id)) m.set(e.object_id, e); }); return m; }, [events]);
  PENDING = new Set([...latestEvent.values()].filter(e => e.classification === 'authorized_pending').map(e => e.object_id));
  SUSPECT = new Set([...latestEvent.values()].filter(e => e.classification === 'authorized_pending' && e.risk_level === 'suspicious').map(e => e.object_id));
  const sysOfAgent = useMemo(() => { const m: Record<string, string> = {}; objects.forEach(o => { if (o.agent_name && !m[o.agent_name]) m[o.agent_name] = systemOf(o); }); return m; }, [objects]);
  const systems = useMemo(() => [...new Set(objects.map(systemOf))], [objects]);
  const counts = useMemo(() => ({
    total: objects.length, ok: objects.filter(o => o.last_result === 'trusted').length,
    changed: objects.filter(o => o.last_result === 'changed' && !PENDING.has(o.id)).length, deleted: objects.filter(o => o.last_result === 'deleted').length,
    pending: objects.filter(o => o.last_result === 'changed' && PENDING.has(o.id)).length, pendingSusp: objects.filter(o => o.last_result === 'changed' && SUSPECT.has(o.id)).length,
    fresh: objects.filter(o => o.control_state === 'current').length, notFresh: objects.filter(o => o.control_state !== 'current').length,
  }), [objects]);
  const deviationEvents = events.filter(e => ['unauthorized', 'authorized_pending', 'approved'].includes(e.classification));
  const scored = deviationEvents.filter(e => e.risk_score !== null);
  const suspiciousOpen = objects.filter(o => isDeviation(o) && latestEvent.get(o.id)?.risk_level === 'suspicious').length;
  const offline = (data?.agents || []).filter(a => !a.online);

  if (!user) return <main className="login"><form onSubmit={doLogin}><div className="logo big"><Shield /></div><h1>Контроль целостности</h1><p>Модуль автоматизированного контроля целостности программного обеспечения банковской информационной системы</p>
    <label>Имя пользователя<input autoComplete="username" required value={login} onChange={e => setLogin(e.target.value)} /></label>
    <label>Пароль<input type="password" autoComplete="current-password" required value={password} onChange={e => setPassword(e.target.value)} /></label>
    {error && <p className="alert bad">{error}</p>}<button className="primary" disabled={busy}>{busy ? 'Вход…' : 'Войти'}</button></form></main>;

  // ---------------- страницы
  const title = selected ? 'Карточка файла' : eventOpen ? 'Событие №' + eventOpen.id : NAV.find(n => n[0] === page)?.[1];

  const statusBanner = (() => {
    if (offline.length) return <div className="banner warn"><b>Контроль нарушен на {offline.length} {offline.length === 1 ? 'узле' : 'узлах'}:</b> {offline.map(a => NODE[a.agent_name] || a.agent_name).join(', ')}. Агент не выходит на связь, новые изменения на этих узлах сейчас не обнаруживаются.<button onClick={() => go('system')}>К серверам →</button></div>;
    if (counts.changed + counts.deleted) return <div className="banner bad"><b>Есть нарушения целостности: {num(counts.changed + counts.deleted)} файлов.</b> Изменены без заявки — {num(counts.changed)}, удалены — {num(counts.deleted)}. Их нужно разобрать: выяснить причину и восстановить файлы либо утвердить изменение.{counts.pendingSusp ? ` Ещё ${num(counts.pendingSusp)} изменены по заявке, но модель считает изменение непохожим на заявленные работы — проверить до подтверждения.` : ''}{counts.pending - counts.pendingSusp ? ` ${num(counts.pending - counts.pendingSusp)} изменены по заявке и ждут подтверждения администратора — это не нарушение.` : ''}<button onClick={() => { setFFilter('violation'); go('files'); }}>Показать нарушения →</button></div>;
    if (counts.pendingSusp) return <div className="banner ml"><b>Нарушений нет, но {num(counts.pendingSusp)} изменений по заявке выглядят подозрительно.</b> Формально они разрешены, однако модель считает, что они не похожи на заявленные работы. Проверьте их до подтверждения.<button onClick={() => { setFFilter('pending_suspicious'); go('files'); }}>Показать →</button></div>;
    if (counts.pending) return <div className="banner info"><b>Нарушений нет.</b> {num(counts.pending)} файлов изменены по согласованной заявке и ждут подтверждения администратором.<button onClick={() => { setFFilter('pending'); go('files'); }}>Показать →</button></div>;
    if (counts.notFresh) return <div className="banner warn"><b>Нарушений не найдено, но {num(counts.notFresh)} файлов давно не проверялись.</b> Их текущее состояние неизвестно.</div>;
    return <div className="banner ok"><b>Нарушений не обнаружено.</b> Все {num(counts.total)} файлов совпадают с эталонами и проверены не позднее {data?.freshness_seconds} с назад.</div>;
  })();

  const sysRows = systems.map(s => { const os = objects.filter(o => systemOf(o) === s); return { label: s, total: os.length, values: [os.filter(o => o.last_result === 'trusted' && o.control_state === 'current').length, os.filter(o => isDeviation(o)).length, os.filter(o => o.last_result === 'changed' && PENDING.has(o.id) && !SUSPECT.has(o.id)).length, os.filter(o => o.last_result === 'changed' && SUSPECT.has(o.id)).length, os.filter(o => !isDeviation(o) && !(o.last_result === 'changed' && PENDING.has(o.id)) && !(o.last_result === 'trusted' && o.control_state === 'current')).length] }; });
  const sysSeries = [{ name: 'В порядке', color: C.ok }, { name: 'Нарушение (изменён или удалён без заявки)', color: C.bad }, { name: 'Изменён по заявке, ждёт подтверждения администратора', color: C.info }, { name: 'По заявке, но подозрительно', color: C.ml }, { name: 'Нет свежих данных / нет эталона', color: C.warn }];
  const evSeries = [{ name: 'Похожи на обычную работу (по оценке модели)', color: C.info }, { name: 'Необычные / подозрительные', color: C.ml }, { name: 'Без оценки', color: C.muted }];
  const pickRisk = (e: Ev) => e.risk_level === 'suspicious' ? 1 : e.risk_level === 'typical' ? 0 : 2;

  const attention = objects.filter(o => isDeviation(o) || SUSPECT.has(o.id) && o.last_result === 'changed').map(o => ({ o, e: latestEvent.get(o.id) })).sort((a, b) => (b.e?.risk_score ?? -1) - (a.e?.risk_score ?? -1)).slice(0, 8);
  const delays = deviationEvents.map(e => (parse(e.detected_at)!.getTime() - (parse(e.observed_at)?.getTime() ?? parse(e.detected_at)!.getTime())) / 1000).filter(x => x >= 0);
  const avgDelay = delays.length ? delays.reduce((a, b) => a + b, 0) / delays.length : null;

  const Home = <>
    {statusBanner}
    <div className="kpis">
      <Kpi label="Файлов на контроле" value={num(counts.total)} sub={`${systems.length} систем, ${(data?.agents || []).length} узлов`} onClick={() => { setFFilter('all'); go('files'); }} />
      <Kpi label="Проверены вовремя" value={pct(counts.fresh, counts.total) + '%'} sub={`${num(counts.fresh)} файлов, срок ${data?.freshness_seconds} с`} tone={counts.notFresh ? 'warn' : 'ok'} onClick={() => { setFFilter('stale'); go('files'); }} />
      <Kpi label="Нарушения" value={num(counts.changed + counts.deleted)} sub={`изменены без заявки ${num(counts.changed)}, удалены ${num(counts.deleted)}`} tone={counts.changed + counts.deleted ? 'bad' : 'ok'} onClick={() => { setFFilter('violation'); go('files'); }} />
      <Kpi label="Ждут подтверждения" value={num(counts.pending)} sub="изменены по заявке; подтверждает администратор" tone={counts.pending ? 'info' : undefined} onClick={() => { setFFilter('pending'); go('files'); }} />
      <Kpi label="По заявке, но подозрительно" value={num(counts.pendingSusp)} sub="модель: не похоже на заявленные работы" tone={counts.pendingSusp ? 'ml' : undefined} onClick={() => { setFFilter('pending_suspicious'); go('files'); }} />
    </div>
    <div className="grid two">
      <Card title="Состояние по системам" hint="Каждая полоса — все файлы системы. Цвет показывает, сколько из них совпадает с эталоном, изменено или не имеет свежих данных."><HBars rows={sysRows} series={sysSeries} /></Card>
      <Card title="Что разобрать первым" hint="Нарушения (изменения и удаления без заявки) и подозрительные изменения по заявке. Порядок задаёт модель машинного обучения: сверху — изменения, меньше всего похожие на обычную работу. Нажмите на файл, чтобы узнать, что делать.">
        {attention.length ? <ul className="todo">{attention.map(({ o, e }) => { const st = fileState(o); return <li key={o.id}><button className="link" onClick={() => void run(() => openFile(o))}><b>{shortName(o)}</b><small>{systemOf(o)} · обнаружено {ago(e?.detected_at || o.checked_at, now)}</small></button><Pill tone={st.tone}>{st.label}</Pill>{st.key === 'violation' && (e?.risk_level === 'suspicious' ? <Pill tone="ml" title="Модель считает это нарушение необычным: разобрать в первую очередь.">Подозрительное</Pill> : e?.risk_level === 'typical' ? <Pill tone="muted" title="Модель считает это изменение похожим на обычную работу. Нарушением оно от этого быть не перестаёт.">похоже на обычное</Pill> : null)}</li>; })}</ul>
          : <p className="empty">Нарушений и подозрительных изменений нет.</p>}
      </Card>
    </div>
    <Card title="Обнаруженные изменения по времени" hint="Сколько изменений файлов обнаружено в каждый интервал и как их оценила модель.">
      {deviationEvents.length ? <StackedBars data={timeline(deviationEvents, pickRisk)} series={evSeries} yLabel="изменений" /> : <p className="empty">Изменений пока не обнаружено.</p>}
    </Card>
    <div className="grid three">
      <Card title="Свежесть данных"><Donut value={counts.fresh} total={counts.total} color={counts.notFresh ? C.warn : C.ok} label="файлов проверены в пределах срока" /></Card>
      <Card title="Скорость обнаружения" hint="Время от момента, когда агент увидел изменённый файл, до записи события на сервере.">
        <div className="big-num">{avgDelay === null ? '—' : avgDelay.toFixed(1) + ' с'}</div><p className="muted">среднее по {num(delays.length)} событиям{delays.length ? `, максимум ${Math.max(...delays).toFixed(1)} с` : ''}</p></Card>
      <Card title="Уведомления" hint="Сообщения в систему мониторинга безопасности (SIEM / SOC).">
        {(() => { const d = data?.delivery || []; const ok = d.filter(x => x.status === 'delivered').length; return <><div className="big-num">{num(ok)} / {num(d.length)}</div><p className="muted">доставлено и подтверждено получателем{d.length - ok ? `; в очереди ${num(d.length - ok)}` : ''}</p></>; })()}
      </Card>
    </div>
  </>;

  // файлы
  const fFilters: [string, string, (o: Obj) => boolean][] = [
    ['all', 'Все файлы', () => true], ['violation', 'Нарушения', o => fileState(o).key === 'violation'],
    ['pending_suspicious', 'По заявке, но подозрительно', o => fileState(o).key === 'pending_suspicious'], ['pending', 'Ждут подтверждения администратора', o => fileState(o).key === 'pending'], ['ok', 'В порядке', o => fileState(o).key === 'ok'],
    ['stale', 'Нет свежих данных', o => o.control_state !== 'current'], ['no_baseline', 'Нет эталона', o => fileState(o).key === 'no_baseline']];
  const ORDER: Record<string, number> = { violation: 0, pending_suspicious: 1, pending: 2, no_baseline: 3, ok: 4 };
  const fRows = objects.filter(o => (fFilters.find(f => f[0] === fFilter)?.[2] || (() => true))(o) && (!fSystem || systemOf(o) === fSystem) && (!fSearch || (o.name + ' ' + o.path).toLowerCase().includes(fSearch.toLowerCase())))
    .sort((a, b) => (ORDER[fileState(a).key] - ORDER[fileState(b).key]) || ((a.control_state === 'current' ? 1 : 0) - (b.control_state === 'current' ? 1 : 0)) || a.id - b.id);
  const PER = 50;
  const Files = <>
    <Card title="Как читать статусы файлов" className="legend-card">
      <div className="status-legend">{[STATUS.ok, STATUS.violation_changed, STATUS.violation_deleted, STATUS.pending, STATUS.pending_suspicious].map(s => <div key={s.label}><Pill tone={s.tone}>{s.label}</Pill><p>{s.hint}</p><p className="todo-text"><b>Что делать:</b> {s.todo}</p></div>)}
        <div><Pill tone="warn">Нет свежих данных</Pill><p>{STALE_HINT}</p><p className="todo-text"><b>Что делать:</b> проверить сервер во вкладке «Серверы и уведомления».</p></div></div>
    </Card>
    <Card title={`Файлы на контроле`} actions={admin && <button className="ghost" onClick={() => setAddForm(!addForm)}>{addForm ? 'Отмена' : '+ Добавить файл'}</button>}>
    {addForm && <form className="inline-form" onSubmit={e => { e.preventDefault(); const f = new FormData(e.currentTarget); void run(async () => { await api('/objects', post(Object.fromEntries(f))); setAddForm(false); await load(); setNotice('Файл поставлен на контроль. Эталон утверждается отдельно в карточке файла.'); }); }}>
      <label>Название<input name="name" required placeholder="АБС · conf/new.conf" /></label><label>Ответственный<input name="owner" required /></label><label className="wide">Полный путь к файлу на узле<input name="path" required /></label><button className="primary" disabled={busy}>Поставить на контроль</button></form>}
    <div className="chips">{fFilters.map(([k, t, f]) => <button key={k} className={'chip' + (fFilter === k ? ' on' : '')} onClick={() => { setFFilter(k); setFPage(0); }}>{t}<span>{num(objects.filter(o => f(o) && (!fSystem || systemOf(o) === fSystem)).length)}</span></button>)}</div>
    <div className="toolbar"><select value={fSystem} onChange={e => { setFSystem(e.target.value); setFPage(0); }}><option value="">Все системы</option>{systems.map(s => <option key={s}>{s}</option>)}</select><input placeholder="Поиск по имени или пути" value={fSearch} onChange={e => { setFSearch(e.target.value); setFPage(0); }} /></div>
    <div className="table"><table><thead><tr><th>Файл</th><th>Система</th><th>Статус <Help text="Совпадает ли файл с утверждённым эталоном (сравнение контрольной суммы SHA-256). Красный — нарушение, синий — ожидаемое изменение по заявке, зелёный — всё в порядке." /></th><th>Последняя проверка <Help text={`Когда агент последний раз проверил файл. Агенты проверяют все файлы непрерывно, по кругу; результат считается свежим ${data?.freshness_seconds} с.`} /></th></tr></thead>
      <tbody>{fRows.slice(fPage * PER, fPage * PER + PER).map(o => { const st = fileState(o); return <tr key={o.id} onClick={() => void run(() => openFile(o))} className="clickable">
        <td><b>{shortName(o)}</b></td><td>{systemOf(o)}</td><td><Pill tone={st.tone} title={st.hint + ' Что делать: ' + st.todo}>{st.label}</Pill></td>
        <td>{o.control_state === 'current' ? <span className="fresh">● {ago(o.checked_at, now)}</span> : <Pill tone="warn" title={STALE_HINT}>Нет свежих данных</Pill>}</td></tr>; })}</tbody></table></div>
    {!fRows.length && <p className="empty">Нет файлов по выбранным условиям.</p>}
    <Pager page={fPage} per={PER} total={fRows.length} set={setFPage} />
  </Card></>;

  // карточка файла
  const File = selected && (() => { const o = objects.find(x => x.id === selected.id) || selected; const st = fileState(o); const evs = events.filter(e => e.object_id === o.id); const last = latestEvent.get(o.id);
    return <><button className="back" onClick={() => setSelected(null)}>← Назад</button>
      <Card title={shortName(o)} actions={<div className="row"><Pill tone={st.tone}>{st.label}</Pill>{o.control_state !== 'current' && <Pill tone="warn" title={STALE_HINT}>Нет свежих данных</Pill>}</div>}>
        <p className="path">{o.path}</p>
        <div className={'explain ' + st.tone}><div><b>Что это значит.</b> {st.hint}{o.control_state !== 'current' && ' ' + STALE_HINT}</div><div><b>Что делать.</b> {st.todo}</div>
          {st.key === 'pending_suspicious' && last && <div><b>Почему модель сомневается.</b> {reasons(last.features).slice(1, 6).join('; ')}.</div>}
          {st.key === 'violation' && last?.risk_level && <div><b>Оценка модели.</b> {last.risk_level === 'suspicious' ? 'Изменение необычное по сравнению с обычной работой администраторов — разобрать в первую очередь.' : 'Изменение похоже на обычную работу, но оно не согласовано, поэтому остаётся нарушением.'} ({reasons(last.features).slice(0, 3).join('; ')})</div>}
          {admin && (st.key === 'pending' || st.key === 'pending_suspicious') && last?.classification === 'authorized_pending' && <div className="row"><button className="primary" onClick={() => setApproveFor(last)}>Подтвердить изменение</button></div>}
          {!admin && st.key !== 'ok' && <div className="muted small">Вы вошли как оператор: подтверждать изменения и утверждать эталоны может только администратор.</div>}
        </div>
        <dl className="facts"><div><dt>Система</dt><dd>{systemOf(o)}</dd></div><div><dt>Узел (агент)</dt><dd>{o.agent_name || '—'}</dd></div><div><dt>Ответственный</dt><dd>{o.owner}</dd></div><div><dt>Последняя проверка</dt><dd>{fmt(o.checked_at)}<small>{ago(o.checked_at, now)}</small></dd></div></dl>
        <div className="hashes"><div><small>Контрольная сумма сейчас (SHA-256)</small><code className={o.digest && o.digest !== o.baseline_digest ? 'diff' : ''}>{o.digest || (o.last_result === 'deleted' ? 'файл отсутствует' : '—')}</code></div><div><small>Утверждённый эталон (SHA-256)</small><code>{o.baseline_digest || 'эталон не утверждён'}</code></div></div>
        <div className="row"><button className="ghost" disabled={busy} onClick={() => void run(async () => { await api(`/objects/${o.id}/check`, { method: 'POST' }); await load(); setNotice('Файл проверен по запросу.'); })}>Проверить сейчас</button>{admin && st.key === 'violation' && o.last_result === 'changed' && <button className="ghost" onClick={() => setBaselineFor(o)}>Изменение законное — утвердить как эталон</button>}</div>
      </Card>
      <Card title="История изменений файла">{evs.length ? <EventTable rows={evs} /> : <p className="empty">Изменений файла не обнаруживалось.</p>}</Card>
      <Card title="Утверждённые эталоны">{baselines.map(b => <div className="baseline" key={b.id}><b>Эталон №{b.id}</b>{b.is_active ? <Pill tone="ok">действует</Pill> : <Pill tone="muted">в архиве</Pill>}<small>{fmt(b.created_at)} · {b.approved_by}</small><code>{b.digest}</code></div>)}</Card></>; })();

  // события
  function EventTable({ rows }: { rows: Ev[] }) {
    return <div className="table"><table><thead><tr><th>Когда</th><th>Файл</th><th>Что произошло</th><th>Основание</th><th>Оценка модели <Help text="Насколько изменение необычно по сравнению со штатными (0 — обычное, 1 — крайне необычное). Черта — порог, выше которого изменение отмечается как подозрительное." /></th></tr></thead>
      <tbody>{rows.map(e => { const b = BASIS[e.classification] || [e.classification, 'muted' as Tone]; return <tr key={e.id} className="clickable" onClick={() => { setSelected(null); setEventOpen(e); }}>
        <td className="nowrap">{fmtTime(e.observed_at || e.detected_at)}<small>{parse(e.observed_at || e.detected_at)?.toLocaleDateString('ru-RU')}</small></td>
        <td><b>{shortName({ name: e.object_name })}</b><small>{systemOf({ name: e.object_name })}</small></td><td><Pill tone={(KIND[e.kind || ''] || ['', 'muted'])[1] as Tone} title={KIND_HINT[e.kind || '']}>{whatOf(e)}</Pill></td><td>{b[0] === '—' ? <span className="muted">—</span> : <Pill tone={b[1]}>{b[0]}</Pill>}</td>
        <td><ScoreBar score={e.risk_score} level={e.risk_level} threshold={thrOf(e)} /></td></tr>; })}</tbody></table></div>;
  }
  const eFilters: [string, string, (e: Ev) => boolean][] = [['all', 'Все изменения', e => e.kind !== 'initial'], ['suspicious', 'Подозрительные нарушения', e => e.classification === 'unauthorized' && e.risk_level === 'suspicious'],
    ['unauthorized', 'Без заявки', e => e.classification === 'unauthorized'], ['pending', 'По заявке', e => ['authorized_pending', 'approved'].includes(e.classification)], ['deleted', 'Удаления', e => e.kind === 'deleted'],
    ['pending_susp', 'По заявке, но подозрительно', e => e.classification === 'authorized_pending' && e.risk_level === 'suspicious'], ['restored', 'Файл восстановлен', e => e.kind === 'restored'], ['initial', 'Первые проверки', e => e.kind === 'initial']];
  const eRows = events.filter(e => (eFilters.find(f => f[0] === eFilter)?.[2] || (() => true))(e) && (!eSearch || (e.object_name + ' ' + e.path).toLowerCase().includes(eSearch.toLowerCase())));
  const Events = <Card title="Журнал изменений">
    <div className="chips">{eFilters.map(([k, t, f]) => <button key={k} className={'chip' + (eFilter === k ? ' on' : '')} onClick={() => { setEFilter(k); setEPage(0); }}>{t}<span>{num(events.filter(f).length)}</span></button>)}</div>
    <div className="toolbar"><input placeholder="Поиск по файлу" value={eSearch} onChange={e => { setESearch(e.target.value); setEPage(0); }} /></div>
    {eRows.length ? <EventTable rows={eRows.slice(ePage * PER, ePage * PER + PER)} /> : <p className="empty">Событий по выбранным условиям нет.</p>}
    <Pager page={ePage} per={PER} total={eRows.length} set={setEPage} /></Card>;
  const EventView = eventOpen && <><button className="back" onClick={() => setEventOpen(null)}>← Назад</button>
    <Card title={shortName({ name: eventOpen.object_name })} actions={<Pill tone={(KIND[eventOpen.kind || ''] || ['', 'muted'])[1] as Tone}>{whatOf(eventOpen)}</Pill>}>
      <p className="path">{eventOpen.path}</p><p>{eventOpen.message}</p>
      <dl className="facts"><div><dt>Что произошло</dt><dd>{whatOf(eventOpen)}</dd></div><div><dt>Агент увидел</dt><dd>{fmt(eventOpen.observed_at)}</dd></div><div><dt>Сервер записал</dt><dd>{fmt(eventOpen.detected_at)}</dd></div><div><dt>Система</dt><dd>{systemOf({ name: eventOpen.object_name })}</dd></div></dl>
      <h3>Оценка модели машинного обучения</h3><ScoreBar score={eventOpen.risk_score} level={eventOpen.risk_level} threshold={thrOf(eventOpen)} />
      {eventOpen.features && <><p className="muted">Признаки, по которым модель оценивала изменение:</p><ul className="reasons">{reasons(eventOpen.features).map(r => <li key={r}>{r}</li>)}</ul></>}
      <div className="row"><button className="ghost" onClick={() => { const o = objects.find(x => x.id === eventOpen.object_id); if (o) void run(() => openFile(o)); }}>Открыть карточку файла</button></div>
    </Card></>;

  // машинное обучение
  const m = ins?.model;
  const wm = ins?.window_model;
  const winScored = scored.filter(e => e.model_scope === 'window'), genScored = scored.filter(e => e.model_scope !== 'window');
  const hist = (() => { const bins = 20; const arr = Array.from({ length: bins }, (_, i) => ({ label: (i / bins).toFixed(2), values: [0, 0] })); genScored.forEach(e => { const i = Math.min(bins - 1, Math.floor(e.risk_score! * bins)); arr[i].values[e.risk_level === 'suspicious' ? 1 : 0] += 1; }); return arr; })();
  const factorRows: [string, (e: Ev) => boolean][] = [['Удаление файла', e => !!e.features?.deleted], ['После перерыва в контроле', e => !!e.features?.after_gap],
    ['Массовое изменение (10+ файлов)', e => Math.expm1(e.features?.batch_log || 0) >= 10], ['Исполняемый файл / библиотека', e => e.features?.object_kind === 2], ['Одиночное изменение конфигурации', e => e.features?.object_kind === 0 && Math.expm1(e.features?.batch_log || 0) < 10]];
  const pctTxt = (a: number, b: number) => `${num(a)} из ${num(b)}`;
  function Compare({ cols, rows }: { cols: [string, string][]; rows: { title: string; hint: string; vals: number[]; fmt: (v: number) => string; better: 'less' | 'more' }[] }) {
    return <div className="compare" style={{ ['--cols' as string]: cols.length }}><div className="compare-head"><span />{cols.map(([t, c]) => <span key={t} style={{ color: c }}>{t}</span>)}</div>
      {rows.map(r => { const max = Math.max(...r.vals) || 1; const best = r.better === 'less' ? Math.min(...r.vals) : Math.max(...r.vals);
        return <div className="compare-row" key={r.title}><span>{r.title}<Help text={r.hint} /></span>{r.vals.map((v, i) => <div key={i}><div className="cbar" style={{ width: v / max * 100 + '%', background: cols[i][1] }} /><b className={v === best ? 'best' : ''}>{r.fmt(v)}</b></div>)}</div>; })}</div>;
  }
  const MlPage = <>
    <Card title="Зачем здесь машинное обучение">
      <p>Изменение <b>без заявки</b> модуль и так фиксирует как нарушение — для этого достаточно сравнения с эталоном, модель не нужна. Модель решает две другие задачи:</p>
      <ol className="steps"><li><b>Проверка изменений по заявке — главная задача.</b> Заявка делает изменение формально разрешённым, и под прикрытием согласованных работ можно подменить не тот файл. Отдельная модель сравнивает каждое изменение по заявке с обычными плановыми работами и отмечает непохожие. Такой файл получает статус <Pill tone="ml">По заявке, но подозрительно</Pill>, и администратор видит предупреждение перед подтверждением.</li>
        <li><b>Порядок разбора нарушений.</b> Вторая модель расставляет нарушения по необычности: подмена библиотеки ночью — выше, чем одиночная правка конфигурации днём.</li></ol>
      <p className="muted">Модель не решает, нарушена ли целостность, и может ошибаться в обе стороны — результаты её проверки показаны ниже.</p>
    </Card>

    <h2 className="section">1. Проверка изменений по заявке</h2>
    <div className="kpis">
      <Kpi label="Изменений по заявке" value={num(winScored.length)} sub="оценено моделью окна работ" />
      <Kpi label="Похожи на плановые работы" value={num(winScored.filter(e => e.risk_level === 'typical').length)} sub="можно подтверждать после обычной проверки" tone="info" />
      <Kpi label="По заявке, но подозрительно" value={num(winScored.filter(e => e.risk_level === 'suspicious').length)} sub="проверить до подтверждения" tone="ml" onClick={() => { setEFilter('pending_susp'); go('events'); }} />
      <Kpi label="Порог" value={(wm?.threshold_score ?? 0).toFixed(2)} sub="выше — подозрительно" />
    </div>
    <Card title="Подозрительные изменения по заявке" hint="Изменения, сделанные в согласованном окне работ, которые модель сочла непохожими на заявленные работы, и причины такой оценки.">
      {winScored.some(e => e.risk_level === 'suspicious') ? <div className="table"><table><thead><tr><th>Файл</th><th>Когда</th><th>Оценка</th><th>Почему модель так решила</th></tr></thead><tbody>{winScored.filter(e => e.risk_level === 'suspicious').sort((a, b) => b.risk_score! - a.risk_score!).map(e => <tr key={e.id} className="clickable" onClick={() => setEventOpen(e)}>
        <td><b>{shortName({ name: e.object_name })}</b><small>{systemOf({ name: e.object_name })} · {whatOf(e)}</small></td><td className="nowrap">{fmtTime(e.observed_at)}</td><td><ScoreBar score={e.risk_score} level={e.risk_level} threshold={thrOf(e)} /></td><td className="small">{reasons(e.features).slice(1, 5).join('; ')}</td></tr>)}</tbody></table></div>
        : <p className="empty">Подозрительных изменений по заявке пока не было.</p>}
    </Card>
    <Card title="По каким признакам модель проверяет изменение по заявке">
      <div className="criteria">{[
        ['Вид файла и заявка', 'В заявке в основном конфигурации, а изменена библиотека или исполняемый файл.'],
        ['Удаление', 'При обновлении файлы обычно заменяют, а не удаляют.'],
        ['Перерыв в контроле', 'Изменение обнаружено сразу после того, как агент не выходил на связь.'],
        ['Отрыв от основных работ', 'Основная часть файлов заявки изменена разом, а этот — отдельно, раньше или намного позже.'],
        ['Время от открытия окна', 'Работы по вечерней заявке идут глубокой ночью, через много часов после открытия окна.'],
        ['Повторное изменение', 'Тот же файл изменён ещё раз в том же окне.'],
        ['Одновременные изменения без заявки', 'В те же минуты на серверах банка происходят изменения без всякой заявки.'],
        ['Время суток, день недели, объём, вид файла, история', 'Общие признаки: как обычно проводятся работы такого рода.'],
      ].map(([t, d]) => <div key={t}><b>{t}</b><p>{d}</p></div>)}</div>
    </Card>
    {wm?.metrics && (() => { const t = wm.metrics!.test, o = wm.metrics!.old_model, r = wm.metrics!.rule_delete_or_gap; const normal = t.FP + t.TN, bad = t.TP + t.FN;
      const cols: [string, string][] = [['Модель окна работ', C.ml], ['Прежняя общая модель', C.muted], ['Правило', '#c3cbd6']];
      return <div className="grid two">
        <Card title="Насколько хорошо модель ловит злоупотребление окном" hint={`Проверка при обучении модели (${fmt(wm.trained_at)}) на ${num(normal + bad)} изменениях по заявке, которые модель не видела при обучении: ${num(normal)} плановых работ и ${num(bad)} случаев злоупотребления окном. Данные сгенерированы (модель работ банка).`}>
          <p>Проверка на {num(normal + bad)} изменениях по заявке: {num(normal)} плановых работ и {num(bad)} случаев злоупотребления окном. Для сравнения — прежняя общая модель и простое правило «тревога, если файл удалён или изменён после перерыва в контроле».</p>
          <Compare cols={cols} rows={[
            { title: 'Поймано злоупотреблений', hint: `Сколько из ${num(bad)} случаев злоупотребления окном отмечено как подозрительные. Больше — лучше.`, vals: [t.TP, o?.TP ?? 0, r.TP], fmt: v => pctTxt(v, bad), better: 'more' },
            { title: 'Ложные тревоги', hint: `Сколько из ${num(normal)} плановых работ ошибочно названо подозрительными. Меньше — лучше.`, vals: [t.FP, o?.FP ?? 0, r.FP], fmt: v => pctTxt(v, normal), better: 'less' },
            { title: 'Из 100 тревог настоящих', hint: 'Точность: какая доля тревог действительно касается злоупотреблений. Больше — лучше.', vals: [Math.round(t.precision * 100), Math.round((o?.precision ?? 0) * 100), Math.round(r.precision * 100)], fmt: v => String(v), better: 'more' },
          ]} />
          <p className="conclusion">Итог: модель окна работ ловит {Math.round(t.recall * 100)}% злоупотреблений окном при {(t.FP / normal * 100).toFixed(1).replace('.', ',')}% ложных тревог на плановых работах (F1 {t.f1.toFixed(2).replace('.', ',')}). Прежняя общая модель ловила {Math.round((o?.recall ?? 0) * 100)}%, правило — {Math.round(r.recall * 100)}%. Пропускает модель {t.FN} из {bad} случаев, поэтому подтверждение изменения по заявке остаётся за администратором.</p>
        </Card>
        <Card title="На каких изменениях модель ошибается" hint="Результаты той же проверки по видам изменений.">
          <h3 className="first">Плановые работы — модель должна молчать</h3><p className="muted small">Как часто модель ошибочно подняла тревогу. Меньше — лучше.</p>
          <div className="factors">{Object.entries(wm.metrics!.by_scenario).filter(([, v]) => !v.label).map(([k, v]) => <div className="factor" key={k}><span>{SCEN_W[k] || k}</span><div className="hbar-track"><div style={{ width: Math.max(1, pct(v.flagged, v.total)) + '%', background: C.info }} /></div><b>{pct(v.flagged, v.total)}%</b><small>{v.flagged} из {num(v.total)} — ложная тревога</small></div>)}</div>
          <h3>Злоупотребление окном — модель должна сработать</h3><p className="muted small">Какую долю случаев модель отметила. Больше — лучше. В скобках — прежняя общая модель.</p>
          <div className="factors">{Object.entries(wm.metrics!.by_scenario).filter(([, v]) => v.label).sort((a, b) => b[1].flagged / b[1].total - a[1].flagged / a[1].total).map(([k, v]) => <div className="factor" key={k}><span>{SCEN_W[k] || k}</span><div className="hbar-track"><div style={{ width: pct(v.flagged, v.total) + '%', background: pct(v.flagged, v.total) < 50 ? C.warn : C.ml }} /></div><b>{pct(v.flagged, v.total)}%</b><small>поймано {v.flagged} из {v.total} (было {v.flagged_old})</small></div>)}</div>
          <p className="muted small">Слабые места (отмечены оранжевым) — случаи, которые модель ловит реже чем в половине случаев. По ним решение целиком остаётся за администратором.</p>
        </Card>
      </div>; })()}

    <h2 className="section">2. Порядок разбора нарушений</h2>
    <div className="kpis">
      <Kpi label="Нарушений оценено" value={num(genScored.length)} sub="изменения и удаления без заявки" />
      <Kpi label="Необычные" value={num(genScored.filter(e => e.risk_level === 'suspicious').length)} sub="разбирать первыми" tone="ml" onClick={() => { setEFilter('suspicious'); go('events'); }} />
      <Kpi label="Похожи на обычную работу" value={num(genScored.filter(e => e.risk_level === 'typical').length)} sub="всё равно нарушения, но ниже в очереди" />
      <Kpi label="Порог" value={thr.toFixed(2)} sub="выше — необычное" />
    </div>
    <div className="grid two">
      <Card title="Распределение оценок нарушений" hint="По горизонтали — оценка модели от 0 (похоже на обычную работу) до 1 (крайне необычно), по вертикали — сколько нарушений получили такую оценку. Правее порога — необычные (фиолетовые).">{genScored.length ? <StackedBars data={hist} series={[{ name: 'Похожи на обычную работу', color: C.info }, { name: 'Необычные', color: C.ml }]} yLabel="нарушений" height={200} /> : <p className="empty">Нарушений пока не было.</p>}</Card>
      <Card title="Какие нарушения модель ставит выше" hint="Для нарушений с данным обстоятельством — какую часть модель сочла необычной.">
        {genScored.length ? <div className="factors">{factorRows.map(([t, f]) => { const g = genScored.filter(f); const sN = g.filter(e => e.risk_level === 'suspicious').length; return <div className="factor" key={t}><span>{t}</span><div className="hbar-track"><div style={{ width: pct(sN, g.length) + '%', background: C.ml }} /></div><b>{g.length ? pct(sN, g.length) + '%' : '—'}</b><small>{num(sN)} из {num(g.length)}</small></div>; })}</div> : <p className="empty">Нет данных.</p>}
      </Card>
    </div>
    <Card title="Самые необычные нарушения" hint="Нарушения с наибольшей оценкой и обстоятельства, которые учитывала модель.">
      {genScored.length ? <div className="table"><table><thead><tr><th>Файл</th><th>Когда</th><th>Оценка</th><th>Обстоятельства</th></tr></thead><tbody>{[...genScored].sort((a, b) => b.risk_score! - a.risk_score!).slice(0, 10).map(e => <tr key={e.id} className="clickable" onClick={() => setEventOpen(e)}>
        <td><b>{shortName({ name: e.object_name })}</b><small>{systemOf({ name: e.object_name })} · {whatOf(e)}</small></td><td className="nowrap">{fmtTime(e.observed_at)}</td><td><ScoreBar score={e.risk_score} level={e.risk_level} threshold={thrOf(e)} /></td><td className="small">{reasons(e.features).slice(0, 4).join('; ')}</td></tr>)}</tbody></table></div> : <p className="empty">Нет данных.</p>}
    </Card>
    {m?.metrics && (() => { const t = m.metrics!.test, r = m.metrics!.rule_without_window; const normal = t.FP + t.TN, bad = t.TP + t.FN;
      return <Card title="Качество модели порядка разбора" hint={`Проверка при обучении (${fmt(m.trained_at)}) на ${num(normal + bad)} размеченных изменениях.`}>
        <p>Сравнение с правилом «необычно всё, что вне окна работ» на {num(normal + bad)} изменениях: {num(normal)} штатных и {num(bad)} нештатных.</p>
        <Compare cols={[['Модель', C.ml], ['Правило', C.muted]]} rows={[
          { title: 'Ложные тревоги', hint: `Сколько штатных изменений из ${num(normal)} названо необычными.`, vals: [t.FP, r.FP], fmt: v => pctTxt(v, normal), better: 'less' },
          { title: 'Найдено нештатных', hint: `Сколько из ${num(bad)} нештатных изменений отмечено.`, vals: [t.TP, r.TP], fmt: v => pctTxt(v, bad), better: 'more' },
          { title: 'Из 100 тревог настоящих', hint: 'Точность.', vals: [Math.round(t.precision * 100), Math.round(r.precision * 100)], fmt: v => String(v), better: 'more' }]} />
        <p className="conclusion">Модель находит почти столько же нештатных изменений, сколько правило, но поднимает в {(r.FP / t.FP).toFixed(1).replace('.', ',')} раза меньше ложных тревог (F1 {t.f1.toFixed(2).replace('.', ',')} против {r.f1.toFixed(2).replace('.', ',')}).</p>
      </Card>; })()}
    <div className="grid two">
      {wm && <Card title="Модель окна работ"><dl className="facts"><div><dt>Алгоритм</dt><dd>Isolation Forest (scikit-learn)</dd></div><div><dt>Версия</dt><dd>{wm.version}</dd></div><div><dt>Обучена</dt><dd>{fmt(wm.trained_at)}</dd></div><div><dt>Признаков</dt><dd>{wm.features.length}</dd></div></dl></Card>}
      {m && <Card title="Модель порядка разбора"><dl className="facts"><div><dt>Алгоритм</dt><dd>{m.algorithm} ({m.library})</dd></div><div><dt>Версия</dt><dd>{m.version}</dd></div><div><dt>Обучена</dt><dd>{fmt(m.trained_at)}</dd></div><div><dt>Признаков</dt><dd>{m.features.length}</dd></div></dl></Card>}
    </div>
  </>;

  // узлы и уведомления
  const dl = data?.delivery || [];
  const System = <>
    <Card title="Серверы банка" hint={`На каждом сервере работает агент. Он по кругу проверяет все файлы сервера и после каждого круга отправляет результаты и сигнал «я на связи». Если сигнала нет дольше ${data?.offline_seconds} с, сервер считается «не на связи».`}>
    <div className="nodes">{(data?.agents || []).map(a => { const sys = sysOfAgent[a.agent_name] || NODE[a.agent_name] || a.agent_name; const own = objects.filter(o => o.agent_name === a.agent_name);
      const lastCheck = own.reduce<string | null>((m, o) => o.checked_at && (!m || parse(o.checked_at)! > parse(m)!) ? o.checked_at : m, null);
      const since = Math.max(0, (now - (parse(a.last_seen_at)?.getTime() || now)) / 1000), limit = data?.offline_seconds || 30;
      const state = !a.online ? ['Нет связи', 'bad', `Агент не присылал сигнал больше ${limit} с. Изменения на этом сервере сейчас не обнаруживаются.`] : a.recovery_required ? ['Идёт полная проверка', 'warn', 'После перерыва агент заново проверяет все файлы сервера. Пока проверка не закончена, данные по файлам не считаются свежими.'] : ['На связи', 'ok', 'Агент работает и регулярно присылает результаты проверок.'];
      return <div className={'node ' + state[1]} key={a.run_uid}><div className="node-head"><Server /><div><b>{sys}</b><small>{a.agent_name}</small></div><Pill tone={state[1] as Tone} title={state[2]}>{state[0]}</Pill></div>
        <div className="signal"><div className="row between"><span>Последний сигнал от агента</span><b>{Math.round(since)} с назад</b></div>
          <div className="signal-track"><div style={{ width: Math.min(100, since / limit * 100) + '%', background: since > limit ? C.bad : since > limit * 0.7 ? C.warn : C.ok }} /></div>
          <small>норма — до {limit} с; дольше — «нет связи»</small></div>
        <dl><div><dt>Файлов на сервере</dt><dd>{num(own.length)}</dd></div><div><dt>Файлы проверены</dt><dd>{ago(lastCheck, now)}</dd></div><div><dt>Кругов проверки</dt><dd>{num(a.received_scans)}</dd></div><div><dt>Потерянные результаты</dt><dd>{a.sequence_complete ? 'нет' : 'есть'}</dd></div></dl></div>; })}
      {!data?.agents.length && <p className="empty">Агенты ещё не подключались.</p>}</div></Card>
    <Card title="Перерывы в контроле" hint="Периоды, когда модуль не мог подтвердить состояние файлов узла. После перерыва агент заново проверяет все файлы. Что происходило с файлами во время перерыва, неизвестно.">
      {data?.gaps.length ? <div className="table"><table><thead><tr><th>Узел</th><th>Причина</th><th>Начало</th><th>Контроль восстановлен</th><th>Длительность</th></tr></thead><tbody>{data.gaps.map(g => { const s = parse(g.started_at)!, e = parse(g.ended_at); return <tr key={g.id}><td><b>{sysOfAgent[g.agent_name] || NODE[g.agent_name] || g.agent_name}</b><small>{g.agent_name}</small></td><td>{GAP_REASON[g.reason] || g.reason}</td><td>{fmt(g.started_at)}</td><td>{e ? fmt(g.ended_at) : <Pill tone="warn">ещё нет</Pill>}</td><td>{e ? Math.round((e.getTime() - s.getTime()) / 1000) + ' с' : '—'}</td></tr>; })}</tbody></table></div> : <p className="empty">Перерывов не было.</p>}
    </Card>
    <Card title="Уведомления в систему мониторинга" hint={data?.receiver_configured ? 'Получатель настроен. «Доставлено» — получатель подтвердил, что сохранил сообщение. Это не означает, что проблема устранена.' : 'Получатель не настроен — сообщения копятся в очереди.'}>
      <div className="kpis small">{Object.entries(NOTE_STATUS).map(([k, [t, tone]]) => <Kpi key={k} label={t} value={num(dl.filter(d => d.status === k).length)} tone={dl.some(d => d.status === k) ? tone : undefined} />)}</div>
      <div className="table"><table><thead><tr><th>Создано</th><th>Тип</th><th>Файл</th><th>Статус</th><th>Попыток</th></tr></thead><tbody>{dl.slice(0, 50).map(n => { const st = NOTE_STATUS[n.status] || [n.status, 'muted' as Tone]; const o = objects.find(x => x.id === n.object_id); return <tr key={n.id}><td className="nowrap">{fmt(n.created_at)}</td><td>{NOTE_KIND[n.kind] || n.kind}</td><td>{o ? shortName(o) : n.object_id ? '№' + n.object_id : 'узел'}</td><td><Pill tone={st[1]}>{st[0]}</Pill></td><td>{n.attempts}</td></tr>; })}</tbody></table></div>
      <p className="muted small">Показаны последние 50 из {num(dl.length)}. Полная история — в отчёте.</p>
    </Card></>;

  const Reports = <>
    <Card title="Выгрузка отчёта о состоянии контроля"><p>В отчёт входит вся база: все файлы с результатом и временем последней проверки, перерывы в контроле, история доставки уведомлений. Время в отчёте — UTC.</p>
      <div className="report-grid">
        <button className="report" disabled={busy} onClick={() => void run(() => report('html'))}><Doc /><b>Отчёт для печати / PDF</b><span>Открывается в новой вкладке. Для PDF: «Печать» → «Сохранить как PDF».</span></button>
        <button className="report" disabled={busy} onClick={() => void run(() => report('csv'))}><Doc /><b>Таблица CSV</b><span>Для Excel и других табличных программ.</span></button>
        <button className="report" disabled={busy} onClick={() => void run(() => report('json'))}><Doc /><b>Данные JSON</b><span>Для передачи в другие системы.</span></button>
      </div></Card>
    <Card title="Что сейчас попадёт в отчёт"><dl className="facts"><div><dt>Файлов</dt><dd>{num(counts.total)}</dd></div><div><dt>С отклонением</dt><dd>{num(counts.changed + counts.deleted)}</dd></div><div><dt>Перерывов в контроле</dt><dd>{num(data?.gaps.length || 0)}</dd></div><div><dt>Уведомлений</dt><dd>{num(dl.length)}</dd></div></dl></Card></>;

  const HelpPage = <div className="glossary">{GLOSSARY.map(([section, items]) => <Card key={section} title={section}><dl>{items.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}</dl></Card>)}</div>;

  return <div className="shell">
    <aside><div className="brand"><div className="logo"><Shield /></div><div><b>Контроль целостности</b><small>программного обеспечения</small></div></div>
      <nav>{NAV.map(([k, t, d]) => <button key={k} className={page === k && !selected && !eventOpen ? 'on' : ''} onClick={() => go(k)}><svg viewBox="0 0 24 24"><path d={d} /></svg>{t}
        {k === 'files' && counts.changed + counts.deleted > 0 && <em className="bad">{counts.changed + counts.deleted}</em>}{k === 'ml' && counts.pendingSusp > 0 && <em className="ml">{counts.pendingSusp}</em>}{k === 'system' && offline.length > 0 && <em className="warn">!</em>}</button>)}</nav>
      <div className="me"><b>{user.name}</b><small>{admin ? 'Администратор' : 'Оператор (только просмотр)'}</small><button onClick={logout}>Выйти</button></div></aside>
    <main>
      <header><div><h1>{title}</h1>{!selected && !eventOpen && <p>{PAGE_HINT[page]}</p>}</div>
        <div className="refresh"><label><input type="checkbox" checked={auto} onChange={e => setAuto(e.target.checked)} />обновлять автоматически</label><span>данные на {fmtTime(data?.generated_at || null)}</span><button className="ghost" disabled={busy} onClick={() => void run(load)}>Обновить</button></div></header>
      {error && <p className="alert bad">{error}</p>}{notice && <p className="alert ok">{notice}</p>}
      {selected ? File : eventOpen ? EventView : page === 'home' ? Home : page === 'files' ? Files : page === 'events' ? Events : page === 'ml' ? MlPage : page === 'system' ? System : page === 'help' ? HelpPage : Reports}
    </main>
    {approveFor && <div className="modal" onClick={() => setApproveFor(null)}><form onClick={e => e.stopPropagation()} onSubmit={e => { e.preventDefault(); const reason = String(new FormData(e.currentTarget).get('reason')); void run(async () => { await api(`/events/${approveFor.id}/approve`, post({ reason })); setApproveFor(null); await load(); setNotice('Изменение подтверждено: новое содержимое файла стало эталоном, предыдущий эталон сохранён в архиве.'); }); }}>
      <h2>Подтвердить изменение по заявке</h2>{approveFor.risk_level === 'suspicious' && <div className="explain ml"><div><b>Внимание: модель считает это изменение непохожим на заявленные работы.</b> {reasons(approveFor.features).slice(1, 6).join('; ')}. Подтверждайте, только если исполнитель работ объяснил, зачем изменён этот файл.</div></div>}<p>Файл <b>{shortName({ name: approveFor.object_name })}</b> изменён во время согласованных работ. После подтверждения его текущее содержимое станет новым эталоном. Подтверждайте, только если убедились, что работы выполнены правильно.</p>
      <label>Комментарий<textarea name="reason" required minLength={3} placeholder="Например: обновление по заявке CHG-1031 проверено, файлы совпадают с дистрибутивом" /></label>
      <div className="row"><button className="primary" disabled={busy}>Подтвердить</button><button type="button" className="ghost" onClick={() => setApproveFor(null)}>Отмена</button></div></form></div>}
    {baselineFor && <div className="modal" onClick={() => setBaselineFor(null)}><form onClick={e => e.stopPropagation()} onSubmit={e => { e.preventDefault(); const reason = String(new FormData(e.currentTarget).get('reason')); void run(async () => { await api(`/objects/${baselineFor.id}/baseline`, post({ reason })); setBaselineFor(null); await load(); if (selected) await openFile(selected); setNotice('Новый эталон утверждён. Предыдущий сохранён в архиве.'); }); }}>
      <h2>Изменение законное — утвердить как эталон</h2><p>Текущее содержимое файла <b>{shortName(baselineFor)}</b> станет новым эталоном, и нарушение по нему закроется. Делайте это, только если выяснили, что изменение законное (например, срочное исправление, согласованное позже). Если изменение незаконное, файл нужно восстановить из дистрибутива, а не утверждать.</p>
      <label>Основание<textarea name="reason" required minLength={3} placeholder="Например: обновление по заявке CHG-1024 проверено" /></label>
      <div className="row"><button className="primary" disabled={busy}>Утвердить</button><button type="button" className="ghost" onClick={() => setBaselineFor(null)}>Отмена</button></div></form></div>}
  </div>;
}

const SCEN: Record<string, string> = { tuning: 'Плановая настройка', release: 'Плановое обновление', urgent: 'Срочное исправление', housekeeping: 'Обслуживание', insider: 'Действия внутреннего нарушителя', during_gap: 'Изменение во время перерыва', mass_change: 'Массовое изменение', binary_swap: 'Подмена исполняемого файла', night_config: 'Ночная правка конфигурации', removal: 'Удаление компонента' };
const SCEN_W: Record<string, string> = { release: 'Плановое обновление', tuning: 'Плановая настройка', housekeeping: 'Регламентное обслуживание', urgent: 'Срочное исправление',
  binary_in_config_request: 'Библиотека изменена по заявке на конфигурации', delete_in_update: 'Удаление файла при обновлении', after_gap_in_window: 'Изменение во время перерыва в контроле',
  late_single: 'Одиночная правка через часы после работ', repeat_edit: 'Повторная правка файла', night_work: 'Работы глубокой ночью по вечерней заявке', cross_system: 'Одновременные изменения без заявки' };

const GLOSSARY: [string, [string, string][]][] = [
  ['Статусы файлов', [
    ['В порядке', 'Файл совпадает с утверждённым эталоном: с момента утверждения эталона его содержимое не менялось. Ничего делать не нужно.'],
    ['Нарушение: изменён', 'Файл отличается от эталона, а согласованных работ (заявки) по нему нет — несанкционированное изменение. Нужно выяснить причину и либо восстановить файл, либо, если изменение законное, утвердить новый эталон.'],
    ['Нарушение: удалён', 'Файл стоит на контроле, но его нет на сервере, и удаление не согласовано. Файл восстанавливают из дистрибутива, случай передают в службу ИБ.'],
    ['Ждёт подтверждения администратора', 'Файл изменён во время согласованных работ по заявке и похож на заявленные работы. Это норма. Администратор проверяет результат и подтверждает изменение — новое содержимое становится эталоном.'],
    ['По заявке, но подозрительно', 'Файл изменён в окне работ по заявке, но модель машинного обучения считает изменение непохожим на заявленные работы (не тот вид файла, удаление, правка после перерыва в контроле и т. п.). Перед подтверждением нужно уточнить у исполнителя, зачем изменён этот файл.'],
    ['Нет свежих данных', 'Сервер давно не получал проверку файла (агент не на связи или идёт повторная полная проверка). Показан последний известный результат.'],
    ['Нет эталона', 'Для файла ещё не утверждён эталон — сравнивать не с чем.'],
  ]],
  ['События (вкладка «События»)', [
    ['Изменён / Удалён', 'Агент обнаружил, что файл перестал совпадать с эталоном или пропал.'],
    ['Файл восстановлен', 'Файл ранее отличался от эталона, а теперь снова совпадает с ним: его вернули в исходное состояние. Нарушение закрыто, запись остаётся в истории.'],
    ['Изменение подтверждено', 'Администратор проверил изменение по заявке и утвердил новое содержимое как эталон.'],
    ['Первая проверка', 'Первая проверка файла после постановки на контроль: содержимое совпало с эталоном. Это не изменение.'],
    ['Основание: без заявки / по заявке', 'Было ли на момент изменения согласованное окно работ по этому файлу.'],
  ]],
  ['Основные понятия', [
    ['Эталон', 'Утверждённая администратором контрольная сумма (SHA-256) правильного содержимого файла. С ней сравнивается каждая проверка.'],
    ['Контрольная сумма (SHA-256)', '«Отпечаток» содержимого файла: если в файле изменится хотя бы один байт, контрольная сумма будет другой.'],
    ['Заявка и окно работ', 'Согласованные работы по конкретным файлам на заданный промежуток времени (например, обновление ДБО с 21:00 до 23:00). Изменение файла из заявки в это время — ожидаемое, а не нарушение.'],
    ['Агент', 'Программа на каждом сервере банка. По кругу проверяет все файлы сервера, считает контрольные суммы и отправляет результаты на сервер модуля.'],
    ['Последний сигнал от агента', 'Агент сообщает «я на связи» после каждого круга проверки. Если сигнала нет дольше порога (сейчас 30 с), сервер считается «не на связи».'],
    ['Перерыв в контроле', 'Время, когда модуль не мог подтвердить состояние файлов сервера (агент перезапускался или не был на связи). Что происходило с файлами в это время, неизвестно, поэтому после перерыва агент заново проверяет все файлы.'],
    ['Свежесть данных', 'Насколько давно файл проверялся. Результат считается свежим заданное время (сейчас 30 с).'],
    ['Уведомление / доставлено', 'Сообщение в систему мониторинга безопасности банка (SIEM / SOC). «Доставлено» — получатель подтвердил, что сохранил сообщение; это не значит, что проблема устранена.'],
  ]],
  ['Роли пользователей', [
    ['Администратор (admin)', 'Ставит файлы на контроль, утверждает эталоны, подтверждает изменения по заявке.'],
    ['Оператор (operator)', 'Только наблюдает и выгружает отчёты: подтверждать изменения и менять эталоны не может.'],
  ]],
  ['Машинное обучение', [
    ['Зачем модель', 'Изменение без заявки и так фиксируется как нарушение сравнением с эталоном. Модель нужна для двух задач: проверить, похожи ли изменения по заявке на заявленные работы, и расставить нарушения по порядку разбора.'],
    ['Модель окна работ', 'Проверяет изменения по заявке. Обучена на плановых работах (обновления, настройки, обслуживание, срочные исправления) и отмечает изменения, которые на них не похожи.'],
    ['Модель порядка разбора', 'Оценивает нарушения: насколько изменение необычно по сравнению с обычной работой администраторов. Сверху списка — самые необычные.'],
    ['Оценка модели (0–1)', 'Чем больше, тем меньше изменение похоже на обычную работу. Черта на шкале — порог: выше порога изменение считается подозрительным (необычным).'],
    ['Подозрительное / похоже на обычное', 'Вывод модели относительно порога. Это подсказка, а не решение: окончательно решает человек.'],
    ['Ложная тревога', 'Модель назвала подозрительным обычное, разрешённое изменение.'],
    ['Пропуск', 'Модель не отметила нештатное изменение. Поэтому решение о нарушении принимает сравнение с эталоном, а не модель.'],
    ['Точность', 'Из всех тревог модели — какая доля настоящих (например, 69 из 100).'],
    ['Полнота', 'Из всех нештатных изменений — какую долю модель нашла.'],
    ['F1-мера', 'Общая оценка, объединяющая точность и полноту: от 0 до 1, больше — лучше.'],
    ['Контрольная выборка', 'Заранее размеченные изменения, которые модель не видела при обучении. На них проверяют качество модели.'],
  ]],
];

function Pager({ page, per, total, set }: { page: number; per: number; total: number; set: (n: number) => void }) {
  if (total <= per) return null; const pages = Math.ceil(total / per);
  return <div className="pager"><button className="ghost" disabled={!page} onClick={() => set(page - 1)}>←</button><span>{page * per + 1}–{Math.min(total, page * per + per)} из {num(total)}</span><button className="ghost" disabled={page >= pages - 1} onClick={() => set(page + 1)}>→</button></div>;
}
function Shield() { return <svg viewBox="0 0 30 34" fill="none"><path d="M15 2 27 7v10c0 7-7 12-12 15C10 29 3 24 3 17V7L15 2Z" stroke="currentColor" strokeWidth="2.2" /><path d="m9 16 4 4 8-9" stroke="currentColor" strokeWidth="2.2" /></svg>; }
function Server() { return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><rect x="3" y="4" width="18" height="7" rx="1.5" /><rect x="3" y="13" width="18" height="7" rx="1.5" /><path d="M7 7.5h.01M7 16.5h.01" /></svg>; }
function Doc() { return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="M6 2h9l5 5v15H6z" /><path d="M14 2v6h6M9 13h7M9 17h7" /></svg>; }
