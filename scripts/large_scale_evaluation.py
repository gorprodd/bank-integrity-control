"""Real-file scale experiment for protocol v2. Isolated DB; no TCP or browser.
Run: python3 scripts/large_scale_evaluation.py --count 10000 --healthy-cycles 3
Time thresholds use wall clock. Outputs retain files, SQLite evidence and individual stages.
"""
import argparse,collections,csv,hashlib,json,os,platform,resource,sys,time
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser()
parser.add_argument('--count',type=int,default=10000)
parser.add_argument('--healthy-cycles',type=int,default=3)
parser.add_argument('--pilot',action='store_true')
parser.add_argument('--output',type=Path)
parser.add_argument('--freshness',type=float,default=120)
parser.add_argument('--offline',type=float,default=60)
args=parser.parse_args()
assert 1<=args.count<=20000
OUT=(args.output or ROOT/'output/large_scale'/datetime.now().strftime('%Y%m%d-%H%M%S')).resolve()
OUT.mkdir(parents=True,exist_ok=False)
FILES=OUT/'files';FILES.mkdir()
os.environ['DATABASE_URL']='sqlite:///'+str(OUT/'experiment.sqlite3')
os.environ['MONITOR_WORKER_ENABLED']='false'
os.environ['MONITOR_FRESHNESS_SECONDS']=str(args.freshness)
os.environ['MONITOR_OFFLINE_SECONDS']=str(args.offline)
os.environ['MONITOR_DEMO_RECEIVER_ENABLED']='true'
os.environ['MONITOR_RECEIVER_URL']='http://test/api/demo-receiver'
sys.path.insert(0,str(ROOT/'backend'));sys.path.insert(0,str(ROOT/'agent'))
import requests,httpx
from fastapi.testclient import TestClient
from sqlalchemy import select,func
from app.main import app
from app.database import Base,engine,SessionLocal
from app.config import settings
from app.models import ControlObject,Baseline,ObjectStatus,IntegrityEvent,Notification,NotificationReceipt,MonitorRun,MonitorScan,ObjectVerification
from app import monitoring as m
from reliable_agent import ReliableAgent
Base.metadata.create_all(engine)
started=time.perf_counter();stages=[];cycles=[];assertions=[];sizes=collections.Counter();manifest=[]
def log(stage_name,**values):
 print(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(),stage=stage_name,**values),ensure_ascii=False),flush=True)
def timed(title,fn,**meta):
 t=time.perf_counter();cpu=time.process_time();result=fn()
 row=dict(stage=title,seconds=time.perf_counter()-t,cpu_seconds=time.process_time()-cpu,**meta)
 stages.append(row);log(title,**row_without_stage(row));return result
def row_without_stage(row):return {k:v for k,v in row.items() if k!='stage'}
def check(name,condition,**details):
 assertions.append(dict(name=name,passed=bool(condition),**json.loads(json.dumps(details))));log('assertion',**assertions[-1])
 if not condition:raise AssertionError(name+': '+str(details))
def content(i):
 size=[1024]*50+[4096]*30+[16384]*15+[65536]*5
 n=size[i%100];header=f'# Synthetic bank software component {i:05d}\nversion=1\nenabled=true\n'.encode()
 seed=hashlib.sha256(str(i).encode()).digest()
 return (header+seed*((n-len(header)+31)//32))[:n]
def setup():
 with SessionLocal() as db:
  objects=[];baselines=[]
  for i in range(args.count):
   folder=FILES/f'component_{i//100:03d}';folder.mkdir(exist_ok=True)
   path=folder/f'config_{i:05d}.dat';data=content(i);path.write_bytes(data);digest=hashlib.sha256(data).hexdigest();sizes[len(data)]+=1
   objects.append(dict(id=i+1,name=f'Компонент {i:05d}',path=str(path),owner='Синтетический стенд',status=ObjectStatus.trusted))
   baselines.append(dict(id=i+1,object_id=i+1,digest=digest,algorithm='sha256',is_active=True,approved_by='test-fixture'))
   manifest.append(dict(object_id=i+1,index=i,path=str(path),bytes=len(data),baseline_sha256=digest))
  # Bulk fixture is preparation, not a benchmark of object registration API.
  db.execute(ControlObject.__table__.insert(),objects);db.execute(Baseline.__table__.insert(),baselines);db.commit()
 with (OUT/'dataset_manifest.csv').open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.DictWriter(f,fieldnames=manifest[0]);w.writeheader();w.writerows(manifest)
timed('prepare_files_and_fixture',setup,objects=args.count)
client=TestClient(app);client.__enter__();client.auth=(settings.admin_user,settings.admin_password)
class Transport:
 offline=False
 def get(self,url,**kwargs):
  if self.offline:raise requests.ConnectionError('Injected transport outage')
  kwargs.pop('timeout',None);return client.get(urlsplit(url).path,**kwargs)
 def post(self,url,**kwargs):
  if self.offline:raise requests.ConnectionError('Injected transport outage')
  kwargs.pop('timeout',None);return client.post(urlsplit(url).path,**kwargs)
transport=Transport()
def make_agent():return ReliableAgent(FILES,'http://test',settings.agent_api_key,'scale-agent',OUT/'agent-spool.sqlite3',transport=transport)
agent=make_agent()
def get_snapshot():
 r=client.get('/api/monitor');r.raise_for_status();return r.json()
def summarize(s):
 return dict(objects=len(s['objects']),results=dict(collections.Counter(o['last_result'] for o in s['objects'])),
             control=dict(collections.Counter(o['control_state'] for o in s['objects'])),gaps=len(s['gaps']),notifications=len(s['delivery']))
def cycle(title):
 timed(title+':deliver_pending',agent.deliver)
 timed(title+':catalog',agent.refresh_catalog)
 payload=timed(title+':hash_and_persist',agent.scan)
 timed(title+':ingest',agent.deliver)
 s=timed(title+':snapshot',get_snapshot)
 cycles.append(dict(title=title,run_uid=agent.run_uid,sequence=payload['sequence'],observations=len(payload['observations']),
                    packet_bytes=len(json.dumps(payload).encode()),**summarize(s)))
 log('cycle_result',**cycles[-1]);return s,payload
result=dict(started_at=datetime.now(timezone.utc).isoformat(),count=args.count,healthy_cycles=args.healthy_cycles,
            platform=platform.platform(),python=sys.version,transport='FastAPI TestClient ASGI in-process; actual files and SQLite; no TCP',
            timeout_clock='actual wall clock; worker disabled, evaluation invoked by API',freshness_seconds=args.freshness,offline_seconds=args.offline,
            dataset_sizes_bytes=dict(sizes),dataset_total_bytes=sum(k*v for k,v in sizes.items()),preparation='bulk SQL fixture; not registration API performance',
            stages=stages,cycles=cycles,assertions=assertions)
try:
 for k in range(args.healthy_cycles):
  s,payload=cycle('healthy_'+str(k+1))
  check('healthy_all_matching_'+str(k+1),all(o['last_result']=='trusted' for o in s['objects']))
  check('healthy_current_'+str(k+1),all(o['control_state']=='current' for o in s['objects']),control=cycles[-1]['control'])
 if not args.pilot:
  altered=max(1,args.count//100);removed=max(1,args.count//200);faults=manifest[:altered];deleted=manifest[altered:altered+removed]
  for item in faults:Path(item['path']).write_bytes(content(item['index'])+b'\nunexpected_change=true\n')
  for item in deleted:Path(item['path']).unlink()
  s,last=cycle('changed_and_deleted')
  expected=dict(trusted=args.count-altered-removed,changed=altered,deleted=removed)
  check('all_deviations_classified',cycles[-1]['results']==expected,expected=expected,actual=cycles[-1]['results'])
  # Exact repeated packet goes through actual route; compare event counts.
  with SessionLocal() as db:before=db.scalar(select(func.count(IntegrityEvent.id)))
  ack=timed('exact_duplicate',lambda:transport.post('http://test/api/agent/monitor/scans',headers=agent.headers,json=last))
  ack.raise_for_status();check('duplicate_ack',ack.json()['duplicate'] is True)
  with SessionLocal() as db:check('duplicate_no_new_events',db.scalar(select(func.count(IntegrityEvent.id)))==before)
  # No agent activity during the actual wait. GET evaluates the real elapsed timeout.
  wait_start=time.perf_counter();time.sleep(args.offline+1)
  s=timed('stopped_agent_snapshot',get_snapshot)
  check('stopped_no_current',all(o['control_state']!='current' for o in s['objects']),wait_seconds=time.perf_counter()-wait_start,states=summarize(s)['control'])
  check('known_deviations_preserved',summarize(s)['results']==expected)
  # A further physical modification while agent is stopped.
  extra=manifest[altered+removed];Path(extra['path']).write_bytes(content(extra['index'])+b'\nchanged_while_stopped=true\n')
  agent=make_agent();s,last=cycle('restart_recovery');expected['trusted']-=1;expected['changed']+=1
  check('restart_found_remaining_change',summarize(s)['results']==expected)
  check('restart_current',all(o['control_state']=='current' for o in s['objects']))
  # Real cached-catalog hashing while transport deliberately rejects requests.
  transport.offline=True
  timed('outage_cycle_1',agent.cycle);timed('outage_cycle_2',agent.cycle)
  pending=agent.pending();check('two_complete_packets_durable',pending==2,pending=pending)
  transport.offline=False
  s,last=cycle('outage_replay_and_fresh_scan')
  check('agent_outbox_drained',agent.pending()==0)
  check('replay_preserves_current',all(o['control_state']=='current' for o in s['objects']))
  for item in faults+deleted+[extra]:Path(item['path']).write_bytes(content(item['index']))
  s,last=cycle('files_restored')
  check('restored_all_matching',summarize(s)['results']=={'trusted':args.count})
  with SessionLocal() as db:
   baselines=db.scalars(select(Baseline).order_by(Baseline.id)).all()
   check('original_baselines_unchanged',all(x.digest==manifest[i]['baseline_sha256'] for i,x in enumerate(baselines)) and len(baselines)==args.count)
  # Receiver unavailable -> retry; retry is measured on a limited sample, not a full backlog claim.
  def reject(*a,**k):raise httpx.ConnectError('Injected receiver outage')
  with SessionLocal() as db:
   pending_ids=list(db.scalars(select(Notification.id).where(Notification.status!='delivered').order_by(Notification.id).limit(25)))
   timed('receiver_outage_sample_25',lambda:m.dispatch(db,post=reject,limit=25));db.commit()
   check('receiver_failure_keeps_notifications',all(db.get(Notification,i).status=='retry' for i in pending_ids))
  time.sleep(2.1)
  def receive(url,**kwargs):
   kwargs.pop('timeout',None);return client.post('/api/demo-receiver',**kwargs)
  # Receiver has independent session on same SQLite DB: outer dispatch only flushes after loop.
  # Process one message per transaction, as the real worker does.
  delivered=0
  t=time.perf_counter()
  for _ in range(25):
   with SessionLocal() as db:delivered+=m.dispatch(db,post=receive,limit=1);db.commit()
  stages.append(dict(stage='receiver_delivery_sample_25',seconds=time.perf_counter()-t))
  with SessionLocal() as db:receipts=db.scalar(select(func.count(NotificationReceipt.notification_uid)))
  check('receiver_saved_sample',delivered==25 and receipts==25,delivered=delivered,receipts=receipts)
  report=timed('json_full_report',lambda:client.get('/api/monitor/report?format=json'))
  report.raise_for_status();(OUT/'report.json').write_text(report.text)
  check('report_contains_all_objects',len(report.json()['objects'])==args.count)
 result['passed']=all(x['passed'] for x in assertions)
except Exception as exc:
 result['passed']=False;result['error']=repr(exc);log('FAILED',error=repr(exc))
finally:
 result['finished_at']=datetime.now(timezone.utc).isoformat();result['elapsed_seconds']=time.perf_counter()-started
 result['max_rss_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if sys.platform=='darwin' else 1024)
 result['rss_scope']='process lifetime peak, includes files fixture, TestClient server, agent and report'
 with SessionLocal() as db:
  result['persisted_counts']={model.__tablename__:db.scalar(select(func.count()).select_from(model)) for model in [ControlObject,Baseline,MonitorScan,ObjectVerification,IntegrityEvent,Notification,NotificationReceipt]}
  result['delivery_status_counts']=dict(db.execute(select(Notification.status,func.count()).group_by(Notification.status)).all())
 result['code_sha256']={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'backend/app/monitoring.py',ROOT/'agent/reliable_agent.py',Path(__file__)]}
 (OUT/'summary.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
 with (OUT/'stages.csv').open('w',encoding='utf-8-sig',newline='') as f:
  w=csv.DictWriter(f,fieldnames=['stage','seconds','cpu_seconds','objects'],extrasaction='ignore');w.writeheader();w.writerows(stages)
 client.__exit__(None,None,None)
 log('finished',passed=result['passed'],output=str(OUT),elapsed=result['elapsed_seconds'])
sys.exit(0 if result['passed'] else 1)
