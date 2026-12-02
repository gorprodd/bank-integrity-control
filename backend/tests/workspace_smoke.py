import sys,os,tempfile
from pathlib import Path
b=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(b/'backend'));os.environ['DATABASE_URL']='sqlite://'
from app.main import app
from app.database import Base,get_db
from app.config import settings
from app.models import IntegrityEvent,ControlObject,EventType,Criticality
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
engine=create_engine('sqlite://',connect_args={'check_same_thread':False},poolclass=StaticPool)
Base.metadata.create_all(engine);factory=sessionmaker(bind=engine,expire_on_commit=False)
def db_session():
 with factory() as db:yield db
app.dependency_overrides[get_db]=db_session
with TestClient(app) as c,tempfile.TemporaryDirectory() as t:
 c.auth=(settings.admin_user,settings.admin_password)
 p=Path(t)/'config.yaml';p.write_text('original')
 r=c.post('/api/objects',json={'name':'Конфигурация','path':str(p),'owner':'Администратор','criticality':'critical'});assert r.status_code==201,r.text
 oid=r.json()['id'];assert c.post(f'/api/objects/{oid}/baseline').status_code==422
 assert c.post(f'/api/objects/{oid}/baseline',json={'reason':'Проверено исходное содержимое'}).status_code==200
 p.write_text('changed');r=c.post(f'/api/objects/{oid}/check');assert r.status_code==200,r.text
 e=r.json();eid=e['id'];assert e['workflow_status']=='new'
 c.auth=(settings.operator_user,settings.operator_password)
 assert c.post('/api/objects',json={'name':'x','path':'/tmp/x'}).status_code==403
 assert c.post(f'/api/objects/{oid}/baseline',json={'reason':'test'}).status_code==403
 r=c.patch(f'/api/events/{eid}/review',json={'workflow_status':'escalated','resolution':'suspicious','assignee':'SOC','reason':'Передано ответственному для расследования'});assert r.status_code==200,r.text
 assert c.get(f'/api/objects/{oid}').json()['status']=='changed'
 assert c.patch(f'/api/events/{eid}/review',json={'workflow_status':'resolved','resolution':'unknown','reason':'Не известно'}).status_code==422
 assert c.get('/api/events?workflow_status=escalated').json()[0]['id']==eid
 assert len(c.get(f'/api/audit?object_id={oid}').json())==4
 with factory() as db:
  for i in range(125):db.add(IntegrityEvent(object_id=oid,event_type=EventType.check,severity=Criticality.critical,message=f'check-{i}',classification='trusted',workflow_status='resolved'))
  db.commit()
 assert len(c.get('/api/events').json())==100
 for kind,extra in [('summary',''),('object',f'&object_id={oid}'),('event',f'&event_id={eid}')]:
  r=c.get(f'/api/reports?kind={kind}&format=html{extra}');assert r.status_code==200,r.text
  assert 'Печать / сохранить в PDF' in r.text
  r=c.get(f'/api/reports?kind={kind}&format=csv{extra}');assert r.status_code==200
  if kind=='summary':assert 'check-124' in r.text and 'Событий;126' in r.text
 # A specific-event report remains complete even with incompatible journal filters.
 r=c.get(f'/api/reports?kind=event&event_id={eid}&object_id=9999&resolution=planned&format=csv')
 assert r.status_code==200 and 'Конфигурация' in r.text and 'Событий;1' in r.text
 assert c.get('/api/events?start=2026-02-01T00:00:00').status_code==422
 assert c.get('/api/events?start=2026-02-02T00:00:00Z&end=2026-02-01T00:00:00Z').status_code==422
 assert c.get('/api/agents').status_code==200
 assert c.get('/api/dashboard').json()['needs_review']==0
 # Planned changes need explicit admin approval; stale evidence must not be approved.
 c.auth=(settings.admin_user,settings.admin_password)
 from datetime import datetime,timedelta,timezone
 now=datetime.now(timezone.utc)
 r=c.post('/api/change-requests',json={'object_id':oid,'title':'Плановое обновление','window_start':(now-timedelta(minutes=5)).isoformat(),'window_end':(now+timedelta(minutes=5)).isoformat()})
 assert r.status_code==201,r.text
 wid=r.json()['id']
 e2=c.post(f'/api/objects/{oid}/check').json()
 assert e2['classification']=='authorized_pending'
 p.write_text('changed-again')
 assert c.post(f"/api/events/{e2['id']}/approve",json={'reason':'Проверено обновление'}).status_code==409
 e3=c.post(f'/api/objects/{oid}/check').json()
 assert c.post(f"/api/events/{e3['id']}/approve",json={'reason':'Проверено текущее содержимое'}).status_code==200
 assert c.get(f'/api/objects/{oid}').json()['status']=='trusted'
 assert c.get(f"/api/events/{e3['id']}").json()['workflow_status']=='new'
 assert c.post(f'/api/change-requests/{wid}/close',json={'reason':'Работы завершены'}).status_code==200
 assert c.post(f'/api/change-requests/{wid}/close',json={'reason':'Повторное закрытие'}).status_code==409
 # Heartbeats must age into offline rather than appearing indefinitely healthy.
 from app.models import Agent
 with factory() as db:
  db.add(Agent(name='stale',host='local',last_seen_at=now-timedelta(minutes=2)))
  db.commit()
 assert c.get('/api/agents').json()[0]['status']=='offline' 
 c.auth=None
 assert c.get('/api/reports').status_code==401
print('PASS: registration, roles, reason, baseline, check, review, filters, audit, full reports (126 events), authentication, stale approval, window close, offline agents')
