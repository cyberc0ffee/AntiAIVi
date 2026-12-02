import json
import threading
import urllib.error
import urllib.request

import pytest

from pyantiai.edr_server import MAX_BODY_BYTES, EdrStore, create_http_server
from pyantiai.logshipper import LogShipper

KEY = "test-key-123"


@pytest.fixture
def server(tmp_path):
    store = EdrStore(tmp_path / "edr.sqlite")
    httpd = create_http_server("127.0.0.1", 0, store, api_key=KEY)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", store
    httpd.shutdown()
    httpd.server_close()


def _call(url, method="GET", body=None, headers=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def test_events_need_the_right_key(server):
    url, _store = server
    assert _call(f"{url}/api/v1/events")[0] == 401
    assert _call(f"{url}/api/v1/events", headers={"X-API-Key": "wrong"})[0] == 401
    assert _call(f"{url}/api/v1/events", headers={"X-API-Key": KEY})[0] == 200
    assert _call(f"{url}/api/v1/health")[0] == 200  # public, counters only


def test_agent_logs_are_stored(server):
    url, store = server
    shipper = LogShipper(server_url=url, agent_id="pc-1", api_key=KEY)
    assert shipper.send({"type": "scan.result", "detection": {"score": 75, "severity": "high", "action": "suspend"}})["sent"]
    assert shipper.send({"type": "agent.heartbeat"})["sent"]
    events = store.query(agent_id="pc-1")
    assert [event["score"] for event in events] == [75]
    assert store.agents()[0]["status"] == "green"


def test_bad_input_gets_a_client_error_not_a_crash(server):
    url, store = server
    auth = {"X-API-Key": KEY, "Content-Type": "application/json"}
    assert _call(f"{url}/api/v1/events?limit=abc", headers=auth)[0] == 400
    assert _call(f"{url}/api/v1/agents?green_seconds=x", headers=auth)[0] == 400
    assert _call(f"{url}/api/v1/events", "POST", b"\xff\xfe not utf-8", auth)[0] == 400
    # a malformed score does not reject the event
    status, body = _call(f"{url}/api/v1/events", "POST", json.dumps({"type": "x", "score": "high"}).encode(), auth)
    assert status == 202 and body["inserted"] == 1
    assert store.query()[0]["score"] is None


def test_oversized_body_is_refused_without_reading_it(server):
    url, _store = server
    headers = {"X-API-Key": KEY, "Content-Length": str(MAX_BODY_BYTES + 1)}
    request = urllib.request.Request(f"{url}/api/v1/events", data=b"{}", method="POST", headers=headers)
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=10)
    assert error.value.code == 413
