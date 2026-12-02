from datetime import datetime, timezone, timedelta
from html import escape
from io import StringIO
import csv
from fastapi import Depends, HTTPException, Query
from fastapi.responses import Response, HTMLResponse
from sqlalchemy import select, or_
from sqlalchemy.orm import Session
from .auth import identity, administrator
from .database import get_db
from .models import AuditEntry, IntegrityEvent, ControlObject, Agent, Baseline, ChangeRequest
from .schemas import EventReview, Reason, ChangeRequestRead, BaselineRead

LABELS = {
'new':'Новое','in_progress':'В работе','resolved':'Разбор завершён','escalated':'Передано на расследование',
'unknown':'Не определён','planned':'Плановое','error':'Ошибочное','suspicious':'Подозрительное',
'critical':'Критическая','high':'Высокая','medium':'Средняя','low':'Низкая',
'created':'Создание','modified':'Изменение','deleted':'Удаление','moved':'Перемещение','check':'Проверка',
'authorized_pending':'В плановом окне, требует подтверждения','unauthorized':'Вне планового окна',
'informational':'Информационное','trusted':'Соответствует эталону','approved':'Состояние подтверждено','read_error':'Ошибка чтения',
'changed':'Изменён','pending':'Ожидает подтверждения','no_baseline':'Нет эталона',
'create_baseline':'Создание эталона','register_object':'Добавление объекта','approve_event':'Подтверждение состояния',
'review_event':'Разбор события','create_window':'Создание окна','close_window':'Закрытие окна','check_object':'Ручная проверка'}
def label(value): return LABELS.get(str(value), str(value))
def audit(db, user, action, reason, object_id=None, event_id=None):
    db.add(AuditEntry(actor=user['name'], action=action, reason=reason, object_id=object_id, event_id=event_id))
def filtered_events(object_id=None, severity=None, event_type=None, workflow_status=None, resolution=None, classification=None, start=None, end=None, q=''):
    if start and start.tzinfo is None or end and end.tzinfo is None:
        raise HTTPException(422, 'Укажите часовой пояс периода')
    if start and end and end < start: raise HTTPException(422, 'Конец периода раньше начала')
    query=select(IntegrityEvent).join(ControlObject)
    for field,value in [('object_id',object_id),('severity',severity),('event_type',event_type),('workflow_status',workflow_status),('resolution',resolution),('classification',classification)]:
        if value is not None: query=query.where(getattr(IntegrityEvent,field)==value)
    if start: query=query.where(IntegrityEvent.detected_at >= start)
    if end: query=query.where(IntegrityEvent.detected_at <= end)
    if q:
        query=query.where(or_(ControlObject.name.icontains(q,autoescape=True),ControlObject.path.icontains(q,autoescape=True),IntegrityEvent.message.icontains(q,autoescape=True)))
    return query.order_by(IntegrityEvent.detected_at.desc(), IntegrityEvent.id.desc())
def utc(value): return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value

def install_routes(app, event_read, object_read):
    @app.get('/api/agents', dependencies=[Depends(identity)])
    def agents(db:Session=Depends(get_db)):
        now=datetime.now(timezone.utc)
        return [dict(id=a.id,name=a.name,host=a.host,last_seen_at=utc(a.last_seen_at),
                     status='online' if now-utc(a.last_seen_at)<timedelta(seconds=60) else 'offline') for a in db.scalars(select(Agent)).all()]

    @app.get('/api/change-requests', response_model=list[ChangeRequestRead], dependencies=[Depends(identity)])
    def windows(db:Session=Depends(get_db)):
        return db.scalars(select(ChangeRequest).order_by(ChangeRequest.window_start.desc())).all()

    @app.post('/api/change-requests/{request_id}/close', dependencies=[Depends(administrator)])
    def close_window(request_id:int,payload:Reason,db:Session=Depends(get_db),user:dict=Depends(administrator)):
        row=db.get(ChangeRequest,request_id)
        if not row: raise HTTPException(404,'Окно не найдено')
        if row.status!='open': raise HTTPException(409,'Окно уже закрыто')
        row.status='closed';audit(db,user,'close_window',payload.reason,row.object_id);db.commit()
        return {'status':'closed'}

    @app.get('/api/objects/{object_id}/baselines',response_model=list[BaselineRead],dependencies=[Depends(identity)])
    def baselines(object_id:int,db:Session=Depends(get_db)):
        if not db.get(ControlObject,object_id): raise HTTPException(404,'Объект не найден')
        return db.scalars(select(Baseline).where(Baseline.object_id==object_id).order_by(Baseline.id.desc())).all()

    @app.get('/api/audit',dependencies=[Depends(identity)])
    def history(object_id:int|None=None,event_id:int|None=None,db:Session=Depends(get_db)):
        query=select(AuditEntry)
        if object_id is not None: query=query.where(AuditEntry.object_id==object_id)
        if event_id is not None: query=query.where(AuditEntry.event_id==event_id)
        return [dict(id=a.id,actor=a.actor,action=a.action,reason=a.reason,object_id=a.object_id,event_id=a.event_id,created_at=utc(a.created_at)) for a in db.scalars(query.order_by(AuditEntry.id.desc())).all()]

    @app.get('/api/events/{event_id}',dependencies=[Depends(identity)])
    def event_details(event_id:int,db:Session=Depends(get_db)):
        event=db.get(IntegrityEvent,event_id)
        if not event: raise HTTPException(404,'Событие не найдено')
        return event_read(db,event)

    @app.patch('/api/events/{event_id}/review',dependencies=[Depends(identity)])
    def review(event_id:int,payload:EventReview,db:Session=Depends(get_db),user:dict=Depends(identity)):
        event=db.scalar(select(IntegrityEvent).where(IntegrityEvent.id==event_id).with_for_update())
        if not event: raise HTTPException(404,'Событие не найдено')
        event.workflow_status=payload.workflow_status;event.resolution=payload.resolution;event.assignee=payload.assignee.strip()
        reason=f'{label(payload.workflow_status)}; {label(payload.resolution)}; ответственный: {event.assignee or "не назначен"}. {payload.reason}'
        audit(db,user,'review_event',reason,event.object_id,event.id);db.commit()
        return event_read(db,event)

    @app.get('/api/reports',dependencies=[Depends(identity)])
    def report(kind:str=Query('summary',pattern='^(summary|object|event)$'),format:str=Query('html',pattern='^(html|csv)$'),
               object_id:int|None=None,event_id:int|None=None,severity:str|None=None,event_type:str|None=None,
               workflow_status:str|None=None,resolution:str|None=None,classification:str|None=None,
               start:datetime|None=None,end:datetime|None=None,q:str='',db:Session=Depends(get_db),user:dict=Depends(identity)):
        if kind=='object' and (not object_id or not db.get(ControlObject,object_id)): raise HTTPException(422,'Выберите существующий объект')
        if kind=='event' and (not event_id or not db.get(IntegrityEvent,event_id)): raise HTTPException(422,'Выберите существующее событие')
        if kind=='event':
            # A report about one event must never silently omit that event due to journal filters.
            object_id=severity=event_type=workflow_status=resolution=classification=start=end=None
            q=''
        query=filtered_events(object_id,severity,event_type,workflow_status,resolution,classification,start,end,q)
        if kind=='event': query=query.where(IntegrityEvent.id==event_id)
        events=db.scalars(query).all()
        objects={o.id:o for o in db.scalars(select(ControlObject)).all()}
        generated=datetime.now(timezone.utc).isoformat()
        filters={k:v for k,v in locals().copy().items() if k in ['object_id','event_id','severity','event_type','workflow_status','resolution','classification','start','end','q'] and v not in (None,'')}
        metadata={'Тип':{'summary':'Сводка за период','object':'Отчёт по объекту','event':'Отчёт по событию'}[kind],'Сформирован':generated,'Часовой пояс':'UTC','Пользователь':user['name'],
                  'Период':f'{start or "начало истории"} — {end or "момент формирования"}',
                  'Фильтры':'; '.join(f'{dict(object_id="Объект",event_id="Событие",severity="Критичность",event_type="Тип",workflow_status="Обработка",resolution="Результат",classification="Контекст",start="С",end="По",q="Поиск")[k]}={label(v)}' for k,v in filters.items()) or 'Без ограничений','Событий':len(events)}
        headers=['ID','Объект','Путь','Обнаружено (UTC)','Получено (UTC)','Тип','Критичность','Классификация','Обработка','Результат','Ответственный','Ожидаемый SHA-256','Фактический SHA-256','Заявка','Сообщение','Новый путь']
        rows=[[e.id,objects[e.object_id].name,e.source_path or objects[e.object_id].path,utc(e.observed_at) or '',utc(e.detected_at),label(e.event_type.value),label(e.severity.value),label(e.classification),label(e.workflow_status),label(e.resolution),e.assignee,e.expected_digest or '',e.actual_digest or '',e.change_request_id or '',e.message,e.destination_path or ''] for e in events]
        ids={e.id for e in events};oids={e.object_id for e in events}
        if object_id: oids.add(object_id)
        actions=[a for a in db.scalars(select(AuditEntry).order_by(AuditEntry.id)).all() if (a.event_id in ids or a.object_id in oids) and (kind!='event' or a.event_id==event_id or a.event_id is None)]
        baseline_rows=[x for x in db.scalars(select(Baseline).order_by(Baseline.id)).all() if x.object_id in oids]
        def safe(value):
            value=str(value)
            return "'"+value if value.startswith(('=','+','-','@','\t','\r')) else value
        if format=='csv':
            out=StringIO();w=csv.writer(out,delimiter=';')
            for key,value in metadata.items(): w.writerow([key,safe(value)])
            w.writerow([]);w.writerow(headers)
            for row in rows:w.writerow([safe(x) for x in row])
            w.writerow([]);w.writerow(['История эталонов','Объект','SHA-256','Активный','Создан (UTC)','Утвердил'])
            for x in baseline_rows:w.writerow([x.id,x.object_id,x.digest,x.is_active,str(utc(x.created_at)),safe(x.approved_by or '')])
            w.writerow([]);w.writerow(['История действий','Время (UTC)','Пользователь','Действие','Причина','Объект','Событие'])
            for a in actions:w.writerow([a.id,str(utc(a.created_at)),safe(a.actor),label(a.action),safe(a.reason),a.object_id,a.event_id])
            return Response('\ufeff'+out.getvalue(),media_type='text/csv; charset=utf-8',headers={'Content-Disposition':f'attachment; filename="integrity-{kind}.csv"'})
        esc=lambda v:escape(str(v))
        title={'summary':'Сводка за период','object':'Отчёт по объекту','event':'Отчёт по событию'}[kind]
        content=f'<h1>{title}</h1>'+''.join(f'<p><b>{esc(k)}:</b> {esc(v)}</p>' for k,v in metadata.items())
        content+='<h2>Состояние объектов на момент формирования</h2>'
        for oid in sorted(oids):
            o=objects[oid];content+=f'<p><b>{esc(o.name)}</b> · {esc(o.path)}<br>Ответственный: {esc(o.owner)}; критичность: {label(o.criticality.value)}; состояние: {label(o.status.value)}; последняя проверка: {esc(utc(o.last_checked_at))}</p>'
        from collections import Counter
        for title2,values in [('По критичности',Counter(label(e.severity.value) for e in events)),('Результаты разбора',Counter(label(e.resolution) for e in events))]:
            content+=f'<h2>{title2}</h2><p>'+('; '.join(f'{esc(k)}: {v}' for k,v in values.items()) or 'Нет событий')+'</p>'
        content+=f'<p>Затронуто объектов: {len(oids)}. Событий вне планового окна: {sum(e.classification=="unauthorized" for e in events)}.</p><h2>События и доказательные атрибуты</h2>'
        for row in rows:
            content+='<section>'+''.join(f'<p><b>{esc(k)}:</b> {esc(v)}</p>' for k,v in zip(headers,row) if v!='')+'</section>'
        if not rows: content+='<p>За выбранный период событий нет.</p>'
        content+='<h2>История эталонов</h2>'
        for x in baseline_rows:content+=f'<section><p>Эталон №{x.id}; объект №{x.object_id}; {esc(utc(x.created_at))}; утвердил: {esc(x.approved_by)}; активный: {"да" if x.is_active else "нет"}</p><p>SHA-256: {x.digest}</p></section>'
        content+='<h2>История действий пользователей</h2>'
        for a in actions:content+=f'<section><p>{esc(utc(a.created_at))} · {esc(a.actor)} · {label(a.action)}</p><p>{esc(a.reason)}</p></section>'
        return HTMLResponse('<!doctype html><html lang="ru"><meta charset="utf-8"><title>'+title+'</title><style>body{font:14px Arial;color:#182b46;max-width:900px;margin:40px auto;padding:0 24px}h1{font-size:28px}h2{margin-top:32px}p{line-height:1.5;overflow-wrap:anywhere}section{border-top:1px solid #cbd5e1;padding:12px 0}section p{margin:5px 0}button{padding:12px 18px;cursor:pointer}@media print{button{display:none}body{margin:0;max-width:none;font-size:10pt}h2{break-after:avoid}section{break-inside:avoid}@page{margin:18mm}}</style><button onclick="window.print()">Печать / сохранить в PDF</button>'+content+'</html>')
