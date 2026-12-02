"""Reproducible acceptance tests. No TCP: actual FastAPI handlers + isolated SQLite.
Timeout tests use an injected clock; they are NOT measurements of real network latency.
"""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'backend'))
sys.path.insert(0, str(ROOT/'agent'))
BOOT = tempfile.TemporaryDirectory(prefix='monitor-suite-')
os.environ['DATABASE_URL'] = 'sqlite:///'+str(Path(BOOT.name)/'startup.db')
os.environ['MONITOR_WORKER_ENABLED'] = 'false'
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import sessionmaker
from app.database import Base, get_db
from app.main import app
from app.config import settings
from app import monitoring as m
from app.models import MonitorRun, MonitorGap, MonitorScan, IntegrityEvent, ObjectVerification, Notification, NotificationReceipt, Baseline
from reliable_agent import ReliableAgent
import requests
import httpx


class Transport:
    def __init__(self, client): self.client=client; self.offline=False
    def request(self, method, url, **kwargs):
        if self.offline: raise requests.ConnectionError('Injected offline')
        from urllib.parse import urlsplit
        kwargs.pop('timeout',None)
        return self.client.request(method,urlsplit(url).path,**kwargs)
    def get(self,url,**kwargs):return self.request('GET',url,**kwargs)
    def post(self,url,**kwargs):return self.request('POST',url,**kwargs)


class MonitoringAcceptance(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='monitor-case-');self.root=Path(self.tmp.name)
        self.engine=create_engine('sqlite:///'+str(self.root/'case.db'),connect_args={'check_same_thread':False})
        Base.metadata.create_all(self.engine);self.factory=sessionmaker(bind=self.engine,expire_on_commit=False)
        def session():
            with self.factory() as db:yield db
        app.dependency_overrides[get_db]=session
        self.clock=datetime.now(timezone.utc)
        self.clockpatch=patch.object(m,'now',lambda:self.clock);self.clockpatch.start()
        self.oldsettings=(settings.monitor_receiver_url,settings.monitor_demo_receiver_enabled)
        settings.monitor_demo_receiver_enabled=True;settings.monitor_receiver_url='http://receiver/api/demo-receiver'
        self.client=TestClient(app);self.client.__enter__();self.client.auth=(settings.admin_user,settings.admin_password)
        self.headers={'X-Agent-Key':settings.agent_api_key}
        self.file=self.root/'controlled'/'config.txt';self.file.parent.mkdir();self.file.write_text('original')
        obj=self.client.post('/api/objects',json={'name':'Конфигурация','path':str(self.file)});self.assertEqual(obj.status_code,201)
        self.oid=obj.json()['id']
        self.assertEqual(self.client.post(f'/api/objects/{self.oid}/baseline',json={'reason':'Проверенное исходное содержимое'}).status_code,200)
        self.runid='run-a';self.start(self.runid)
    def tearDown(self):
        self.client.__exit__(None,None,None);app.dependency_overrides.clear();self.clockpatch.stop()
        settings.monitor_receiver_url,settings.monitor_demo_receiver_enabled=self.oldsettings
        self.engine.dispose();self.tmp.cleanup()
    def start(self, uid):
        r=self.client.post('/api/agent/monitor/start',headers=self.headers,json={'run_uid':uid,'agent_name':'test-agent','root':str(self.file.parent),'host':'test-host'})
        self.assertEqual(r.status_code,200,r.text);self.runid=uid
    def catalog(self):
        r=self.client.get('/api/agent/monitor/catalog',headers=self.headers,params={'run_uid':self.runid});self.assertEqual(r.status_code,200,r.text);return r.json()
    def data(self,seq,**kwargs):
        c=self.catalog();obs=[]
        for o in c['objects']:
            p=Path(o['path']);obs.append({'object_id':o['id'],'checked_at':self.clock.isoformat(),'digest':hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None,'read_error':None})
        return dict(run_uid=self.runid,sequence=seq,catalog_version=c['version'],completed_at=self.clock.isoformat(),observations=obs,**kwargs)
    def send(self,payload):return self.client.post('/api/agent/monitor/scans',headers=self.headers,json=payload)
    def scan(self,seq):
        r=self.send(self.data(seq));self.assertEqual(r.status_code,200,r.text);return r.json()
    def view(self):
        r=self.client.get('/api/monitor');self.assertEqual(r.status_code,200,r.text);return r.json()
    def obj(self):return next(x for x in self.view()['objects'] if x['id']==self.oid)
    def advance(self,seconds):self.clock+=timedelta(seconds=seconds)
    def pulse(self):return self.client.post('/api/agent/monitor/heartbeat',headers=self.headers,json={'run_uid':self.runid})

    def test_K01_unchanged_checks_without_event_flood(self):
        "K1: unchanged files are verified automatically; journal is not flooded"
        self.scan(1)
        with self.factory() as db:first=db.scalar(select(func.count(IntegrityEvent.id)))
        self.scan(2);self.scan(3)
        self.assertEqual(self.obj()['control_state'],'current')
        with self.factory() as db:self.assertEqual(db.scalar(select(func.count(IntegrityEvent.id))),first)
        self.assertEqual(self.obj()['sequence'],3)

    def test_K02_offline_cannot_be_green(self):
        "K2: stopped agent expires connection without replacing last known result"
        self.scan(1);self.advance(settings.monitor_offline_seconds+1)
        o=self.obj();self.assertNotEqual(o['control_state'],'current');self.assertEqual(o['last_result'],'trusted')
        self.assertTrue(any(g['reason']=='offline' for g in self.view()['gaps']))

    def test_K03_heartbeat_does_not_refresh_file(self):
        "K3: heartbeat does not renew actual file-check time"
        self.scan(1);old=self.obj()['checked_at'];self.advance(settings.monitor_freshness_seconds+1)
        self.assertEqual(self.pulse().status_code,200)
        self.assertEqual(self.obj()['checked_at'],old);self.assertEqual(self.obj()['control_state'],'stale')

    def test_K04_changed_during_stop_found_after_restart(self):
        "K4: remaining modification found after restart; baseline unchanged"
        self.scan(1);baseline=self.obj()['baseline_digest'];self.advance(16)
        self.file.write_text('changed');self.start('run-b');self.scan(1)
        self.assertEqual(self.obj()['last_result'],'changed');self.assertEqual(self.obj()['control_state'],'current')
        self.assertEqual(self.obj()['baseline_digest'],baseline)

    def test_K05_restored_while_stopped_keeps_gap(self):
        "K5: final match does not invent transient history or erase restart interval"
        self.scan(1);self.advance(16);self.file.write_text('temporary');self.file.write_text('original')
        self.start('run-b');self.scan(1);self.assertEqual(self.obj()['last_result'],'trusted')
        history=self.view()['gaps'];self.assertTrue(any(g['reason']=='restart' and g['ended_at'] for g in history))
        with self.factory() as db:self.assertEqual(db.scalar(select(func.count(IntegrityEvent.id)).where(IntegrityEvent.classification=='unauthorized')),0)

    def test_K06_agent_continues_checks_offline(self):
        "K6: cached catalog continues local checks during network outage"
        # Use a distinct name, retire the fixture root owner first.
        with self.factory() as db:
            for r in db.scalars(select(MonitorRun)).all():r.active=False
            db.commit()
        transport=Transport(self.client);spool=self.root/'spool.db'
        agent=ReliableAgent(self.file.parent,'http://test',settings.agent_api_key,'durable',spool,transport=transport)
        agent.cycle();self.assertTrue(agent.ready.is_set())
        transport.offline=True;self.file.write_text('offline-change');agent.cycle()
        self.assertGreater(agent.pending(),0)
        transport.offline=False;agent.cycle();self.assertEqual(agent.pending(),0)
        self.assertEqual(self.obj()['last_result'],'changed')

    def test_K07_duplicate_is_idempotent(self):
        "K7: same sequence and payload acknowledged without duplicate scan"
        data=self.data(1);self.assertEqual(self.send(data).status_code,200)
        before=len(self.view()['delivery']);r=self.send(data)
        self.assertTrue(r.json()['duplicate']);self.assertEqual(len(self.view()['delivery']),before)
        with self.factory() as db:self.assertEqual(db.scalar(select(func.count(MonitorScan.id))),1)

    def test_K08_old_success_cannot_replace_new_change(self):
        "K8: late success does not overwrite newer changed observation"
        self.scan(1);self.advance(.1);late=self.data(2)
        self.file.write_text('new-content');self.advance(.1);self.scan(3)
        self.assertEqual(self.obj()['last_result'],'changed');self.assertNotEqual(self.obj()['control_state'],'current')
        self.assertEqual(self.send(late).status_code,200)
        self.assertEqual(self.obj()['last_result'],'changed');self.assertEqual(self.obj()['sequence'],3)
        self.assertEqual(self.obj()['control_state'],'current')

    def test_K09_missing_sequence_and_recovery(self):
        "K9: sequence gap is retained in history after recovery"
        self.scan(1);late=self.data(2);self.scan(3)
        self.assertTrue(any(g['reason']=='sequence' and not g['ended_at'] for g in self.view()['gaps']))
        self.send(late);self.assertTrue(any(g['reason']=='sequence' and g['ended_at'] for g in self.view()['gaps']))

    def test_K10_persistent_agent_outbox_across_restart(self):
        "K10: agent restart retains queued observations and changes boot identity"
        with self.factory() as db:
            for r in db.scalars(select(MonitorRun)).all():r.active=False
            db.commit()
        t=Transport(self.client);spool=self.root/'spool.db'
        a=ReliableAgent(self.file.parent,'http://test',settings.agent_api_key,'durable',spool,transport=t)
        a.cycle();t.offline=True;self.file.write_text('changed');a.cycle();pending=a.pending()
        b=ReliableAgent(self.file.parent,'http://test',settings.agent_api_key,'durable',spool,transport=t)
        self.assertNotEqual(a.run_uid,b.run_uid);self.assertGreater(b.pending(),pending)
        t.offline=False;b.cycle();self.assertEqual(b.pending(),0);self.assertEqual(self.obj()['last_result'],'changed')

    def test_K11_read_error_is_not_success_or_deletion(self):
        "K11: read error preserves last known result but invalidates successful check"
        self.scan(1);d=self.data(2);d['observations'][0].update(digest=None,read_error='PermissionError')
        self.assertEqual(self.send(d).status_code,200)
        self.assertEqual(self.obj()['control_state'],'read_error');self.assertEqual(self.obj()['last_result'],'trusted')

    def test_K12_catalog_change_rejects_old_coverage(self):
        "K12: old catalog does not prove a newly added object or baseline"
        self.scan(1);old=self.data(2);p=self.file.parent/'new.txt';p.write_text('new')
        self.client.post('/api/objects',json={'name':'New','path':str(p)})
        r=self.send(old);self.assertEqual(r.json()['outcome'],'catalog_changed')
        self.assertNotEqual(self.obj()['control_state'],'current')
        self.scan(3);self.assertEqual(self.obj()['control_state'],'current')

    def test_K13_unstable_file_is_not_accepted(self):
        "K13: stable reader detects concurrent file mutation"
        import reliable_agent
        # Агент читает файл вызовами os.read; изменение вносится между чтением и повторной проверкой атрибутов.
        original=os.read;state=dict(changed=False);target=self.file
        def reading(fd,size):
            data=original(fd,size)
            if data and not state['changed']:
                state['changed']=True
                with target.open('ab') as out:out.write(b'X')
            return data
        with patch.object(reliable_agent.os,'read',reading):digest,error=reliable_agent.stable_digest(self.file)
        self.assertTrue(state['changed'])
        self.assertIsNone(digest);self.assertIn('Нестабильное',error)

    def test_K14_receiver_outage_and_retry(self):
        "K14: receiver failure retains notification then delivery recovers"
        self.scan(1)
        def fail(*args,**kwargs):raise httpx.ConnectError('Injected receiver outage')
        with self.factory() as db:
            self.assertEqual(m.dispatch(db,post=fail),0);db.commit()
        self.assertTrue(any(x['status']=='retry' for x in self.view()['delivery']))
        self.advance(5)
        def post(url,**kwargs):
            kwargs.pop('timeout');return self.client.post('/api/demo-receiver',**kwargs)
        with self.factory() as db:self.assertGreater(m.dispatch(db,post=post),0);db.commit()
        self.assertTrue(all(x['status']=='delivered' for x in self.view()['delivery']))

    def test_K15_lost_ack_does_not_duplicate_receiver(self):
        "K15: receiver stores once even when first acknowledgement is lost"
        self.scan(1);calls=[]
        def lost(url,**kwargs):
            kwargs.pop('timeout');r=self.client.post('/api/demo-receiver',**kwargs);calls.append(r)
            raise httpx.ReadTimeout('Injected lost acknowledgement')
        with self.factory() as db:m.dispatch(db,post=lost);db.commit()
        receipts=self.client.get('/api/monitor/receipts').json();self.assertGreater(len(receipts),0)
        self.advance(5)
        def good(url,**kwargs):kwargs.pop('timeout');return self.client.post('/api/demo-receiver',**kwargs)
        with self.factory() as db:m.dispatch(db,post=good);db.commit()
        self.assertEqual(len(self.client.get('/api/monitor/receipts').json()),len(receipts))

    def test_K16_storage_failure_expires_evidence(self):
        "K16: storage failure cannot advance evidence or produce false current state"
        self.scan(1);old=self.obj()['checked_at'];self.advance(31)
        import sqlite3
        with patch.object(ReliableAgent,'connection',side_effect=sqlite3.OperationalError('disk full')):
            with self.assertRaises(sqlite3.OperationalError):
                ReliableAgent(self.file.parent,'http://test','key','x',self.root/'bad.db')
        self.assertEqual(self.obj()['checked_at'],old);self.assertNotEqual(self.obj()['control_state'],'current')

    def test_K17_known_deviation_survives_offline(self):
        "K17: offline quality does not hide previously observed modification"
        self.file.write_text('changed');self.scan(1);self.advance(16)
        self.assertEqual(self.obj()['last_result'],'changed');self.assertNotEqual(self.obj()['control_state'],'current')

    def test_K18_reconnect_requires_scan(self):
        "K18: heartbeat after offline cannot alone restore confirmed control"
        self.scan(1);self.advance(16);self.view();self.assertEqual(self.pulse().status_code,200)
        self.assertNotEqual(self.obj()['control_state'],'current')
        self.scan(2);self.assertEqual(self.obj()['control_state'],'current')

    def test_delayed_pre_outage_scan_cannot_restore_control(self):
        "Delayed pre-outage evidence cannot substitute a post-recovery verification"
        self.scan(1);delayed=self.data(2);self.advance(16);self.view()
        self.assertEqual(self.send(delayed).status_code,200)
        self.assertNotEqual(self.obj()['control_state'],'current')
        self.scan(3);self.assertEqual(self.obj()['control_state'],'current')

    def test_backend_restart_in_real_subprocess(self):
        "Independent backend process reconstructs persisted monitoring evidence"
        import subprocess
        self.scan(1)
        code = "from fastapi.testclient import TestClient; from app.main import app; c=TestClient(app); c.auth=('admin','local-admin-2026'); print(c.get('/api/monitor').json()['objects'][0]['control_state'])"
        env=dict(os.environ,DATABASE_URL='sqlite:///'+str(self.root/'case.db'),PYTHONPATH=str(ROOT/'backend'),MONITOR_WORKER_ENABLED='false')
        r=subprocess.run([sys.executable,'-c',code],env=env,capture_output=True,text=True,timeout=15)
        self.assertEqual(r.returncode,0,r.stderr);self.assertIn('current',r.stdout)

    def test_partial_scan_not_full_coverage(self):
        "Partial observations never prove the full configured set"
        self.scan(1);d=self.data(2);d['observations']=[]
        self.assertEqual(self.send(d).json()['outcome'],'partial');self.assertNotEqual(self.obj()['control_state'],'current')

    def test_new_baseline_invalidates_previous_evidence(self):
        "Baseline revision requires a new actual verification"
        self.scan(1);self.client.post(f'/api/objects/{self.oid}/baseline',json={'reason':'Повторное утверждение эталона'})
        self.assertEqual(self.obj()['control_state'],'config_changed')
        self.scan(2);self.assertEqual(self.obj()['control_state'],'current')

    def test_old_boot_cannot_overwrite_new_boot(self):
        "Delayed retired-boot scan cannot replace current-boot evidence"
        self.scan(1);old=self.data(2);self.advance(.1);self.file.write_text('changed')
        self.start('run-b');self.scan(1);self.assertEqual(self.send(old).json()['outcome'],'historical')
        self.assertEqual(self.obj()['last_result'],'changed')

    def test_future_time_and_conflicting_duplicate_rejected(self):
        "Reject unverifiable future timestamps and altered duplicate sequence"
        d=self.data(1);d['completed_at']=(self.clock+timedelta(seconds=100)).isoformat()
        self.assertEqual(self.send(d).status_code,422)
        d=self.data(1);self.send(d);d['observations'][0]['digest']='a'*64
        self.assertEqual(self.send(d).status_code,409)

    def test_backend_process_state_reconstructed_from_db(self):
        "New database session reconstructs confirmed evidence from persisted state"
        self.scan(1)
        self.engine.dispose()
        self.assertEqual(self.obj()['control_state'],'current')

    def test_reports_include_coverage_and_delivery(self):
        "Reports use full evidence, history and delivery with timezone"
        self.scan(1);self.advance(16);self.view();self.scan(2)
        for fmt in ['html','csv','json']:
            r=self.client.get('/api/monitor/report',params={'format':fmt});self.assertEqual(r.status_code,200)
        self.assertIn('История неподтверждённых интервалов',self.client.get('/api/monitor/report').text)

    def test_automatic_background_checks_without_user_actions(self):
        "Actual agent thread detects a remaining modification without manual check requests"
        with self.factory() as db:
            for r in db.scalars(select(MonitorRun)).all():r.active=False
            db.commit()
        agent=ReliableAgent(self.file.parent,'http://test',settings.agent_api_key,'background',self.root/'background.db',poll_interval=.1,transport=Transport(self.client))
        agent.start()
        try:
            self.assertTrue(agent.ready.wait(4),'Automatic initial scan did not complete')
            self.file.write_text('automatic remaining modification')
            deadline=time.monotonic()+4
            while time.monotonic()<deadline:
                if self.obj()['last_result']=='changed':break
                time.sleep(.03)
            self.assertEqual(self.obj()['last_result'],'changed')
            self.assertEqual(self.obj()['control_state'],'current')
        finally:agent.stop()

    def test_manual_first_check_is_saved_without_full_agent_recovery(self):
        "Optional first manual check stores evidence but cannot restore a recovering agent"
        r=self.client.post(f'/api/objects/{self.oid}/check')
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(self.obj()['last_result'],'trusted')
        self.assertNotEqual(self.obj()['control_state'],'current')
        self.advance(1);self.scan(1);self.assertEqual(self.obj()['control_state'],'current')

    def test_protocol_authentication(self):
        "Machine protocol and monitor UI require separate authentication"
        self.assertEqual(self.client.post('/api/agent/monitor/start',json={'run_uid':'bad','agent_name':'bad','root':'/tmp'}).status_code,401)
        self.client.auth=None;self.assertEqual(self.client.get('/api/monitor').status_code,401)


class RecordingResult(unittest.TextTestResult):
    records=[]
    def startTest(self,test):self.started=time.perf_counter();super().startTest(test)
    def addSuccess(self,test):
        super().addSuccess(test)
        self.records.append(dict(test=test._testMethodName,description=test.shortDescription(),passed=True,duration_ms=round((time.perf_counter()-self.started)*1000,3)))
    def addFailure(self,test,err):
        super().addFailure(test,err);self.records.append(dict(test=test._testMethodName,passed=False,error=self._exc_info_to_string(err,test)))
    def addError(self,test,err):
        super().addError(test,err);self.records.append(dict(test=test._testMethodName,passed=False,error=self._exc_info_to_string(err,test)))


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=2,resultclass=RecordingResult).run(unittest.defaultTestLoader.loadTestsFromTestCase(MonitoringAcceptance))
    out=ROOT/'output/modernization';out.mkdir(parents=True,exist_ok=True)
    artifact=dict(generated_at=datetime.now(timezone.utc).isoformat(),transport='FastAPI TestClient, ASGI in-process; no TCP',
                  timeout_clock='injected deterministic clock; not real-time latency measurement',
                  database='isolated temporary SQLite per test',tests_run=result.testsRun,passed=result.wasSuccessful(),
                  records=RecordingResult.records,python=sys.version,platform=__import__('platform').platform(),
                  code_sha256={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'backend/app/monitoring.py',ROOT/'agent/reliable_agent.py',Path(__file__)]})
    (out/'acceptance_results.json').write_text(json.dumps(artifact,ensure_ascii=False,indent=2))
    sys.exit(0 if result.wasSuccessful() else 1)
