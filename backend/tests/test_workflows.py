import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest
from app.config import settings


def setup_object(client, tmp_path):
    path = tmp_path / "config.txt"
    path.write_bytes(b"original")
    response = client.post("/api/objects", json={"name":"config", "path":str(path)})
    assert response.status_code == 201
    oid = response.json()["id"]
    assert client.post(f"/api/objects/{oid}/baseline", json={"reason":"Содержимое проверено администратором"}).status_code == 200
    return path, oid


def window(client, oid, start=-5, end=5):
    now = datetime.now(timezone.utc)
    return client.post("/api/change-requests", json={"object_id":oid,"title":"update",
        "window_start":(now+timedelta(minutes=start)).isoformat(),
        "window_end":(now+timedelta(minutes=end)).isoformat(),"requested_by":"forged"})


@pytest.mark.parametrize("path,method,payload", [
    ("/api/objects","get",None),("/api/events","get",None),("/api/dashboard","get",None),
    ("/api/session","get",None),("/api/objects","post",{"name":"x","path":"x"}),
    ("/api/objects/1/baseline","post",None),("/api/objects/1/check","post",None),
    ("/api/events/1/approve","post",None),("/api/change-requests","post",{})])
def test_missing_login_rejected(client,path,method,payload):
    client.auth = None
    assert client.request(method,path,json=payload).status_code == 401


def test_roles_and_attribution(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    assert window(client,oid).json()["requested_by"] == settings.admin_user
    path.write_bytes(b"new")
    event=client.post(f"/api/objects/{oid}/check").json()
    client.auth=(settings.operator_user,settings.operator_password)
    assert client.get("/api/objects").status_code==200
    for url in [f"/api/objects/{oid}/baseline",f"/api/events/{event['id']}/approve"]:
        assert client.post(url).status_code==403
    assert window(client,oid).status_code==403
    assert client.post(f"/api/objects/{oid}/check").status_code==200


@pytest.mark.parametrize("case",["changed","deleted","later","baseline"])
def test_stale_approval_rejected(client,tmp_path,case):
    path,oid=setup_object(client,tmp_path)
    assert window(client,oid).status_code==201
    path.write_bytes(b"A")
    event=client.post(f"/api/objects/{oid}/check").json()
    assert event["change_request_id"] is not None
    if case=="changed": path.write_bytes(b"B")
    elif case=="deleted": path.unlink()
    elif case=="later": client.post(f"/api/objects/{oid}/check")
    elif case=="baseline": client.post(f"/api/objects/{oid}/baseline", json={"reason":"Содержимое проверено администратором"})
    before=client.get(f"/api/objects/{oid}").json()
    assert client.post(f"/api/events/{event['id']}/approve", json={"reason":"Содержимое проверено администратором"}).status_code==409
    after=client.get(f"/api/objects/{oid}").json()
    assert after["baseline_digest"]==before["baseline_digest"]
    assert after["status"]==before["status"]


def test_current_approval_success(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    window(client,oid)
    path.write_bytes(b"A")
    event=client.post(f"/api/objects/{oid}/check").json()
    assert client.post(f"/api/events/{event['id']}/approve?approved_by=forged", json={"reason":"Содержимое проверено администратором"}).status_code==200
    obj=client.get(f"/api/objects/{oid}").json()
    assert obj["current_digest"]==obj["baseline_digest"]
    assert obj["status"]=="trusted"
    assert client.post(f"/api/events/{event['id']}/approve", json={"reason":"Содержимое проверено администратором"}).status_code==409


@pytest.mark.parametrize("start,end,expected",[(-10,-5,"unauthorized"),(5,10,"unauthorized"),(-5,5,"authorized_pending")])
def test_window_boundaries(client,tmp_path,start,end,expected):
    path,oid=setup_object(client,tmp_path)
    assert window(client,oid,start,end).status_code==201
    path.write_bytes(b"A")
    assert client.post(f"/api/objects/{oid}/check").json()["classification"]==expected


def test_invalid_window_rejected(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    assert window(client,oid,5,-5).status_code==422


def test_deletion_in_window(client,tmp_path):
    path,oid=setup_object(client,tmp_path);window(client,oid);path.unlink()
    e=client.post(f"/api/objects/{oid}/check").json()
    assert e["classification"]=="authorized_pending" and e["event_type"]=="deleted"
    assert client.post(f"/api/events/{e['id']}/approve", json={"reason":"Содержимое проверено администратором"}).status_code==409


def test_agent_key_duplicate_and_explicit_missing(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    payload={"path":str(path),"event_type":"deleted","actual_digest":None,"event_uid":"one"}
    assert client.post("/api/agent/events",json=payload).status_code==401
    client.auth=None
    headers={"X-Agent-Key":settings.agent_api_key}
    first=client.post("/api/agent/events",json=payload,headers=headers)
    second=client.post("/api/agent/events",json=payload,headers=headers)
    assert first.status_code==second.status_code==200
    assert first.json()["id"]==second.json()["id"]
    assert first.json()["event_type"]=="deleted"
    client.auth=(settings.admin_user,settings.admin_password)
    assert len(client.get("/api/events").json())==1


def test_move_preserves_paths(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    dest=path.with_name("renamed.txt");path.rename(dest)
    e=client.post("/api/agent/events",headers={"X-Agent-Key":settings.agent_api_key},json={
      "path":str(path),"destination_path":str(dest),"event_type":"moved", "actual_digest":hashlib.sha256(dest.read_bytes()).hexdigest()}).json()
    assert e["event_type"]=="moved" and e["destination_path"]==str(dest)
    assert e["classification"]=="unauthorized"


def test_read_error_is_not_deletion(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    e=client.post("/api/agent/events",headers={"X-Agent-Key":settings.agent_api_key},json={
      "path":str(path),"event_type":"check","read_error":"PermissionError"}).json()
    assert e["classification"]=="read_error" and e["event_type"]=="check"
    assert client.get(f"/api/objects/{oid}").json()["status"]=="trusted"


def test_bad_digest_rejected(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    assert client.post("/api/agent/events",headers={"X-Agent-Key":settings.agent_api_key},json={
      "path":str(path),"event_type":"modified","actual_digest":"invalid"}).status_code==422


def test_multiple_delayed_events_do_not_replace_newest_state(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    original=hashlib.sha256(b"original").hexdigest()
    path.write_bytes(b"new")
    now=datetime.now(timezone.utc)
    for minutes,digest in [(1,hashlib.sha256(b"new").hexdigest()),(3,original),(2,original)]:
        assert client.post("/api/agent/events",headers={"X-Agent-Key":settings.agent_api_key},json={
            "path":str(path),"event_type":"modified","actual_digest":digest,
            "observed_at":(now-timedelta(minutes=minutes)).isoformat()}).status_code==200
        assert client.get(f"/api/objects/{oid}").json()["status"]=="changed"


def test_equivalent_registered_paths_share_identity(client,tmp_path):
    path,oid=setup_object(client,tmp_path)
    subdir=path.parent/"subdir"
    subdir.mkdir()
    alias=subdir/".."/path.name
    duplicate=client.post("/api/objects",json={"name":"alias","path":str(alias)})
    assert duplicate.status_code==409
    event=client.post("/api/agent/events",headers={"X-Agent-Key":settings.agent_api_key},json={"path":str(alias),"event_type":"check","actual_digest":hashlib.sha256(b"original").hexdigest()})
    assert event.status_code==200 and event.json()["object_id"]==oid
