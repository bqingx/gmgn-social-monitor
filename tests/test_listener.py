"""Offline tests for credential rotation and the curl_cffi live entry point."""
import asyncio
import base64
from collections import Counter
from dataclasses import replace
import json
import stat
import time

import pytest
from websockets.asyncio.server import serve

import gmgn_social_monitor.listener as listener
from gmgn_social_monitor.credentials import (
    CredentialFile, Credentials, FIELDS, HEADERS, REFRESH, RequestError, refresh,
)


def jwt(expires):
    claims = base64.urlsafe_b64encode(json.dumps({"exp": expires}).encode()).decode().rstrip("=")
    return f"offline.{claims}.signature"


def credential_set(expires=100):
    return Credentials(jwt(expires), jwt(expires + 3600), "sample-device", "sample-fingerprint")


class Response:
    def __init__(self, body, status=200):
        self.body = body
        self.status_code = status

    def json(self):
        return self.body


class Session:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return next(self.responses)


@pytest.fixture
def credential_file(tmp_path, monkeypatch):
    path = tmp_path / "gmgn.json"
    path.write_text(json.dumps({**{f: getattr(credential_set(), f) for f in FIELDS}, "note": "kept"}))
    path.chmod(0o600)
    monkeypatch.setenv("GMGN_CREDENTIALS_FILE", str(path))
    return path


def test_credential_file_load_writeback_and_privacy(credential_file):
    store = CredentialFile()
    assert store.path == credential_file and store.load() == credential_set()
    rotated = replace(credential_set(), access_token=jwt(1900), refresh_token=jwt(5000))
    store.save(rotated)
    assert store.load() == rotated
    assert json.loads(credential_file.read_text())["note"] == "kept"
    assert stat.S_IMODE(credential_file.stat().st_mode) == 0o600
    assert sorted(p.name for p in credential_file.parent.iterdir()) == ["gmgn.json"]
    credential_file.write_text(json.dumps({"access_token": "only"}))
    with pytest.raises(RequestError, match="^credential_missing_field$"):
        store.load()
    credential_file.chmod(0o644)
    with pytest.raises(RequestError, match="^credential_file_not_private$"):
        store.load()
    with pytest.raises(RequestError, match="^credential_load_failed$"):
        CredentialFile(credential_file.parent / "absent.json").load()
    with pytest.raises(RequestError, match="^credential_save_failed$"):
        CredentialFile(credential_file.parent / "absent.json").save(rotated)


def test_credential_lock_is_exclusive(credential_file):
    with CredentialFile().lock():
        with pytest.raises(RequestError, match="^credential_lock_busy$"):
            with CredentialFile().lock():
                pass
    with CredentialFile().lock():
        pass


@pytest.mark.parametrize("rotates", [False, True])
def test_refresh_request_matches_gmgn_contract(rotates):
    original = credential_set()
    data = {"token": jwt(1900), "expire_at": 1900}
    if rotates:
        data = {"access_token": data, "refresh_token": {"token": jwt(5000)}}
    envelope = {"data": {"done": True, "step": 1, "data": data}, "code": 0}
    session = Session(Response(envelope))
    updated = refresh(session, original)
    assert updated.expires == 1900
    assert updated.refresh_token == (jwt(5000) if rotates else original.refresh_token)
    ((refresh_url, refresh_call),) = session.calls
    assert refresh_url == REFRESH
    assert refresh_call["headers"] == HEADERS
    assert refresh_call["json"] == {"refresh_token": original.refresh_token}
    assert "params" not in refresh_call
    assert not refresh_call["allow_redirects"]


def test_refresh_response_cannot_shorten_expiry_or_echo_upstream_error():
    original = credential_set()
    session = Session(Response({"code": 0, "data": {"token": jwt(99)}}),
                      Response({"message": original.refresh_token}, status=401))
    with pytest.raises(RequestError, match="^refresh_expiry_did_not_advance$"):
        refresh(session, original)
    with pytest.raises(RequestError, match="^refresh_http_401$"):
        refresh(session, original)


def test_rotation_retries_storage_without_reusing_the_old_refresh_token(monkeypatch):
    original = credential_set()
    rotated = replace(original, access_token=jwt(1900), refresh_token=jwt(5000))
    refresh_calls = []
    storage_calls = []

    def refresh_once(session, credentials):
        refresh_calls.append(credentials)
        return rotated

    def save(store, credentials):
        storage_calls.append(credentials)
        if len(storage_calls) == 1:
            raise RequestError("credential_save_failed")

    monkeypatch.setattr(listener, "refresh", refresh_once)
    monkeypatch.setattr(listener.CredentialFile, "save", save)
    renewal = listener.Renewal()
    with pytest.raises(RequestError, match="credential_save_failed"):
        renewal(original)
    assert renewal(original) == rotated
    assert refresh_calls == [original]
    assert storage_calls == [rotated, rotated]


def test_push_deduplication_and_metadata_only_logging(capsys):
    stats = Counter()
    seen = {}
    frame = json.dumps({"channel": listener.PERSONAL[0], "data": [
        {"u": {"s": "private-handle"}, "tw": "tweet", "c": {"t": "private-text"}, "ts": 1},
    ]})
    for _ in range(2):
        listener.report_push(frame, listener.PERSONAL, stats, seen)
    assert stats["personal_tweets"] == 1
    output = capsys.readouterr().out
    assert "private-" not in output
    assert json.loads(output)["excerpt_length"] == 12


def test_local_websocket_renewal_keeps_old_stream_until_new_ack_and_heartbeat(monkeypatch, capsys):
    original = credential_set(int(time.time()) + 4)
    rotated = replace(original, access_token=jwt(original.expires + 1800))
    channels = listener.PERSONAL + listener.PUBLIC
    connections = []
    peer_heartbeats = []
    live = set()

    async def server(ws):
        index = len(connections)
        connections.append([])
        live.add(index)
        try:
            for channel in channels:
                frame = json.loads(await ws.recv())
                connections[index].append(frame)
                assert frame["channel"] == channel
                if channel in listener.PERSONAL:
                    assert frame["access_token"] == (original if index == 0 else rotated).access_token
                elif channel == "twitter_monitor_translation":
                    assert "access_token" not in frame
                    assert frame["data"] == [{"lang": "zh-CN"}]
                else:
                    assert "access_token" not in frame
                    assert frame["data"] == [{"chain": "sol"}]
                if index == 1:
                    assert 0 in live
                await ws.send(json.dumps({"channel": "ack", "data": [{"ack_id": frame["id"]}]}))
            frame = json.loads(await ws.recv())
            peer_heartbeats.append(frame)
            await ws.send(json.dumps({"channel": "heartbeat", "data": [{"server_ts": 123}]}))
            await ws.send(json.dumps({"channel": listener.PERSONAL[0], "data": [
                {"u": {"s": "private-handle"}, "ts": index + 1, "c": {"t": "private-text"}},
            ]}))
            await ws.wait_closed()
        finally:
            live.remove(index)

    async def run():
        async with serve(server, "127.0.0.1", 0) as service:
            port = service.sockets[0].getsockname()[1]
            monkeypatch.setattr(listener, "WS_URL", f"ws://127.0.0.1:{port}/v2/ws")
            monkeypatch.setattr(listener.Renewal, "__call__", lambda self, current: rotated)
            return await asyncio.to_thread(listener.listen, original, channels, 4, 3, False)

    assert asyncio.run(run()) == 0
    assert len(connections) == 2
    assert all(frame["action"] == "heartbeat" for frame in peer_heartbeats)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [row["overlap"] for row in lines if row["event"] == "subscribed"] == [False, True]
    assert lines[-1]["renewals"] == 1
    assert lines[-1]["personal_tweets"] == 2
    assert lines[-1]["errors"] == 0


def test_reconnects_after_libcurl_receive_error(monkeypatch, capsys):
    attempts = []

    class Connection:
        def __init__(self, channels, credentials, reconnect):
            attempts.append(reconnect)
            self.buffer = []
            self.heartbeats = 1

        def receive(self, max_wait=1):
            if len(attempts) == 1:
                raise listener.CurlError("private-transport-details")
            time.sleep(0.05)
            return None

        def close(self):
            pass

    monkeypatch.setattr(listener, "Connection", Connection)
    assert listener.listen(credential_set(int(time.time()) + 1800),
                           listener.PERSONAL, 2, 300, False) == 0
    assert attempts == [False, True]
    output = capsys.readouterr().out
    lines = [json.loads(line) for line in output.splitlines()]
    assert "private-transport-details" not in output
    assert lines[-1]["reconnects"] == 1
    assert lines[-1]["errors"] == 1


def test_heartbeat_reuses_latest_nested_server_timestamp(monkeypatch):
    clock = [10]
    sent = []

    class WebSocket:
        def send_json(self, data, **kwargs):
            sent.append(data)

        def recv(self, **kwargs):
            return (b'{"channel":"heartbeat","data":[{"server_ts":123}]}',
                    listener.CurlWsFlag.TEXT)

    monkeypatch.setattr(listener.time, "monotonic", lambda: clock[0])
    connection = object.__new__(listener.Connection)
    connection.ws = WebSocket()
    connection.last_reply = connection.next_ping = clock[0]
    connection.server_ms = connection.heartbeats = 0
    connection.receive()
    clock[0] += 5
    connection.receive()
    assert [frame["srv_ts"] for frame in sent] == [0, 123]
    assert all(type(frame["client_ts"]) is int for frame in sent)
    assert connection.heartbeats == 2


def test_listen_switches_to_imported_credentials_without_a_gap(credential_file, monkeypatch, capsys):
    store = CredentialFile()
    original = credential_set(int(time.time()) + 1800)
    imported = credential_set(int(time.time()) + 3600)
    used = []

    class Connection:
        def __init__(self, channels, credentials, reconnect):
            used.append(credentials)
            self.buffer = []
            self.heartbeats = 1
            if len(used) == 1:
                store.stage(imported)

        def receive(self, max_wait=1):
            time.sleep(0.05)
            return None

        def close(self):
            pass

    monkeypatch.setattr(listener, "Connection", Connection)
    assert listener.listen(original, listener.PERSONAL, 2.5, 300, False, store=store) == 0
    assert used == [original, imported]
    assert store.load() == imported and not store.incoming.exists()
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [row["overlap"] for row in lines if row["event"] == "subscribed"] == [False, True]
    assert any(row["event"] == "imported" for row in lines)


def test_renewal_writes_to_the_injected_store(tmp_path, monkeypatch):
    default_path = tmp_path / "default.json"
    custom_path = tmp_path / "custom.json"
    monkeypatch.setenv("GMGN_CREDENTIALS_FILE", str(default_path))
    store = CredentialFile(custom_path)
    original = credential_set(100)
    rotated = replace(original, access_token=jwt(1900))
    store.install(original)
    monkeypatch.setattr(listener, "refresh", lambda session, creds: rotated)
    assert listener.Renewal(store)(original) == rotated
    assert store.load() == rotated
    assert not default_path.exists()


def test_renewal_recovers_if_credentials_file_was_removed(tmp_path, monkeypatch):
    path = tmp_path / "removed.json"
    store = CredentialFile(path)
    original = credential_set(100)
    rotated = replace(original, access_token=jwt(1900))
    monkeypatch.setattr(listener, "refresh", lambda session, creds: rotated)
    assert not path.exists()
    assert listener.Renewal(store)(original) == rotated
    assert store.load() == rotated


def test_permanent_refresh_error_halts_refresh_loop_until_reimported(tmp_path, monkeypatch, capsys):
    store = CredentialFile(tmp_path / "creds.json")
    now = int(time.time())
    original = credential_set(now + 10)
    fresh = credential_set(now + 3600)
    store.install(original)

    refresh_calls = []
    reauth_events = []

    def fail_401(session, creds):
        refresh_calls.append(creds)
        raise RequestError("refresh_http_401")

    class Conn:
        def __init__(self, channels, credentials, reconnect):
            self.buffer = []
            self.heartbeats = 1

        def receive(self, max_wait=1):
            time.sleep(0.05)
            return None

        def close(self):
            pass

    class Obs:
        def publish(self, frame, creds):
            pass

        def problem(self, reason):
            pass

        def set_reauth(self, flag, reason):
            reauth_events.append((flag, reason))
            if flag:
                store.stage(fresh)

        def update(self, credentials, connected, heartbeats, stats):
            pass

    monkeypatch.setattr(listener, "refresh", fail_401)
    monkeypatch.setattr(listener, "Connection", Conn)
    assert listener.listen(original, listener.PERSONAL, 1.5, 300, False, observer=Obs(), store=store) == 0
    # Refresh was attempted only once before halting on permanent 401, then cleared on adopt.
    assert len(refresh_calls) == 1
    assert (True, "refresh_http_401") in reauth_events
    assert (False, None) in reauth_events
    assert store.load() == fresh
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert any(row["event"] == "reauth_required" for row in lines)


def test_publish_exception_is_isolated_and_channel_counts_recorded(monkeypatch, capsys):
    now = int(time.time())
    creds = credential_set(now + 3600)
    frames = [
        json.dumps({"channel": listener.PERSONAL[0], "data": [{"i": "1", "c": {"t": "a"}}]}),
        json.dumps({"channel": listener.PERSONAL[0], "data": [{"i": "2", "c": {"t": "b"}}]}),
    ]
    delivered = []

    class Conn:
        def __init__(self, channels, credentials, reconnect):
            self.buffer = []
            self.heartbeats = 1
            self._it = iter(frames)

        def receive(self, max_wait=1):
            try:
                return next(self._it)
            except StopIteration:
                time.sleep(0.05)
                return None

        def close(self):
            pass

    class FlakyObs:
        def publish(self, frame, credentials):
            delivered.append(frame)
            if len(delivered) == 1:
                raise TimeoutError("event loop busy")

        def problem(self, reason):
            pass

        def update(self, credentials, connected, heartbeats, stats):
            pass

    monkeypatch.setattr(listener, "Connection", Conn)
    assert listener.listen(creds, listener.PERSONAL, 0.5, 300, False, observer=FlakyObs()) == 0
    assert len(delivered) == 2
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert any(row["event"] == "publish_error" for row in lines)
    assert lines[-1]["connections"] == 1
    assert lines[-1][listener.PERSONAL[0]] == 2
    assert lines[-1]["errors"] == 1


def test_force_refresh_event_triggers_early_renewal(tmp_path, monkeypatch):
    import threading

    store = CredentialFile(tmp_path / "creds.json")
    now = int(time.time())
    original = credential_set(now + 1800)
    rotated = replace(original, access_token=jwt(now + 3600))
    store.install(original)
    trigger = threading.Event()
    trigger.set()

    class Conn:
        def __init__(self, channels, credentials, reconnect):
            self.buffer = []
            self.heartbeats = 1

        def receive(self, max_wait=1):
            time.sleep(0.05)
            return None

        def close(self):
            pass

    monkeypatch.setattr(listener, "Connection", Conn)
    monkeypatch.setattr(listener, "refresh", lambda session, creds: rotated)
    assert listener.listen(
        original, listener.PERSONAL, 0.6, 300, False, store=store, force_refresh=trigger,
    ) == 0
    assert store.load() == rotated


def test_unstable_disconnect_keeps_increasing_backoff(monkeypatch):
    now = int(time.time())
    creds = credential_set(now + 3600)
    connect_times = []

    class FlappingConn:
        def __init__(self, channels, credentials, reconnect):
            connect_times.append(time.monotonic())
            self.buffer = []
            self.heartbeats = 1

        def receive(self, max_wait=1):
            raise listener.CurlError("kicked immediately")

        def close(self):
            pass

    monkeypatch.setattr(listener, "Connection", FlappingConn)
    monkeypatch.setattr(listener, "_backoff_delay", lambda s: s)
    monkeypatch.setattr(listener, "STABLE_CONNECTION_SEC", 60.0)
    # In ~2.3s: t=0 connect#1 (fail -> wait 1s), t=1 connect#2 (fail -> wait 2s), t=3 > 2.3s.
    listener.listen(creds, listener.PERSONAL, 2.2, 300, False)
    assert len(connect_times) == 2
    assert connect_times[1] - connect_times[0] >= 0.9


def test_rotation_timeout_releases_lock_for_adopt(tmp_path, monkeypatch):
    import threading

    store = CredentialFile(tmp_path / "creds.json")
    now = int(time.time())
    original = credential_set(now + 10)
    imported = credential_set(now + 3600)
    store.install(original)
    unblock = threading.Event()

    def hung_refresh(session, creds):
        unblock.wait(5)
        return creds

    class Conn:
        def __init__(self, channels, credentials, reconnect):
            self.buffer = []
            self.heartbeats = 1

        def receive(self, max_wait=1):
            time.sleep(0.05)
            return None

        def close(self):
            pass

    monkeypatch.setattr(listener, "ROTATION_TIMEOUT", 0.25)
    monkeypatch.setattr(listener, "refresh", hung_refresh)
    monkeypatch.setattr(listener, "Connection", Conn)
    store.stage(imported)
    try:
        assert listener.listen(original, listener.PERSONAL, 1.8, 300, False, store=store) == 0
    finally:
        unblock.set()
    assert store.load() == imported and not store.incoming.exists()
