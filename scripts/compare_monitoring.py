"""Compare explicitly defined presentation rules on identical isolated fault scenarios.
Run from module root: python3 scripts/compare_monitoring.py
Uses actual FastAPI handlers/SQLite; timeout progression is injected, not wall time.
"""
import csv
import importlib.util
import json
from pathlib import Path
from datetime import datetime, timezone
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('acceptance',ROOT/'backend/tests/test_monitoring_v2.py')
suite=importlib.util.module_from_spec(spec);spec.loader.exec_module(suite)
SCENARIOS=[
 ('normal','Штатная сверка',True),
 ('offline','Остановка агента',False),
 ('heartbeat','Связь без новой сверки',False),
 ('sequence','Пропуск номера сверки',False),
 ('restart','Перезапуск без сверки',False),
 ('read_error','Ошибка чтения',False),
 ('catalog','Изменение перечня',False),
 ('partial','Неполная сверка',False),
 ('recovered','Восстановленная сверка',True),
 ('changed','Изменённое содержимое',False),
]
rows=[]
for repeat in range(1,6):
 for code,title,expected in SCENARIOS:
  case=suite.MonitoringAcceptance('test_K01_unchanged_checks_without_event_flood')
  case.setUp()
  try:
   case.scan(1)
   if code=='offline':case.advance(16)
   elif code=='heartbeat':case.advance(31);case.pulse()
   elif code=='sequence':case.scan(3)
   elif code=='restart':case.start('run-b')
   elif code=='read_error':
    d=case.data(2);d['observations'][0].update(digest=None,read_error='Injected PermissionError');case.send(d)
   elif code=='catalog':
    extra=case.file.parent/'extra.txt';extra.write_text('extra')
    case.client.post('/api/objects',json={'name':'Дополнительный объект','path':str(extra)})
   elif code=='partial':
    d=case.data(2);d['observations']=[];case.send(d)
   elif code=='recovered':case.advance(16);case.view();case.scan(2)
   elif code=='changed':case.file.write_text('modified');case.scan(2)
   o=case.obj()
   baseline=o['last_result']=='trusted'
   modern=baseline and o['control_state']=='current'
   rows.append(dict(repeat=repeat,scenario=code,title=title,expected_current_match=expected,
      last_result=o['last_result'],control_state=o['control_state'],baseline_current_match=baseline,
      modern_current_match=modern,baseline_false_positive=baseline and not expected,
      modern_false_positive=modern and not expected,modern_correct=modern==expected))
  finally:case.tearDown()
out=ROOT/'output/modernization';out.mkdir(parents=True,exist_ok=True)
result=dict(generated_at=datetime.now(timezone.utc).isoformat(),scenario_count=len(SCENARIOS),repeats=5,
    observation_count=len(rows),baseline_rule='last_result == trusted',
    modern_rule='last_result == trusted AND control_state == current',
    metric='false current positive presentation; not undetected attacks',
    transport='ASGI TestClient; injected timeout clock; isolated SQLite and real local files',
    baseline_false_positives=sum(r['baseline_false_positive'] for r in rows),
    modern_false_positives=sum(r['modern_false_positive'] for r in rows),
    modern_correct=sum(r['modern_correct'] for r in rows),rows=rows)
(out/'comparison.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
with (out/'comparison.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.DictWriter(f,fieldnames=rows[0].keys());w.writeheader();w.writerows(rows)
print(json.dumps({k:v for k,v in result.items() if k!='rows'},ensure_ascii=False,indent=2))
assert all(r['modern_correct'] for r in rows), 'Unexpected classification; inspect comparison.json'
