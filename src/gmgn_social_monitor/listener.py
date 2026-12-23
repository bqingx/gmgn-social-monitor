"""Listen to GMGN's personal X streams using curl_cffi, with credentials from a private file."""
import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime
from hashlib import sha256
import json
import math
import resource
from secrets import token_hex
import time
from urllib.parse import urlencode
from uuid import uuid4

from curl_cffi import CurlError, CurlWsFlag, requests
from curl_cffi.requests import WebSocketTimeout

from gmgn_social_monitor.credentials import (
    CredentialFile, DEFAULT_CLIENT_ID, HEADERS, ORIGIN, RequestError,
    SESSION_IMPERSONATE, app_version, refresh, response_data,
)
from gmgn_social_monitor.protocol import CHANNEL, TAIPEI, is_heartbeat, payload, tweet_summaries

PERSONAL = (CHANNEL, "twitter_user_monitor_token")
PUBLIC = (
    "twitter_monitor_basic",
    "twitter_monitor_token",
    "twitter_monitor_express",
    "twitter_monitor_translation",
)
DEFAULT_TRANSLATION_LANG = "zh-CN"
WS_URL = "wss://ws.gmgn.ai/v2/ws"
FOLLOWING = f"{ORIGIN}/vas/api/v1/twitter/user/following/list"


def log(event, **fields):
    now = datetime.now(TAIPEI).isoformat(timespec="seconds")
    print(json.dumps({"time": now, "event": event, **fields}, ensure_ascii=False), flush=True)


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, TAIPEI).isoformat(timespec="seconds")


def params(credentials, reconnect=False):
    client_id = credentials.client_id or DEFAULT_CLIENT_ID
    return dict(
        device_id=credentials.device_id, tab_id=str(uuid4()), fp_did=credentials.fp_did,
        client_id=client_id, from_app="gmgn", app_ver=app_version(client_id),
        tz_name="Asia/Taipei", tz_offset=28800, app_lang="en", os="web",
        uuid=token_hex(8), reconnect=int(reconnect),
    )


def gmgn_session():
    return requests.Session(impersonate=SESSION_IMPERSONATE, trust_env=False)


def following_users(session, credentials):
    query = params(credentials)
    users, pages = [], set()
    while True:
        response = session.get(
            FOLLOWING, params=query,
            headers={**HEADERS, "Authorization": f"Bearer {credentials.access_token}"},
            timeout=8, allow_redirects=False,
        )
        data = response_data(response, "following")
        if not isinstance(data, dict) or not isinstance(data.get("users"), list):
            raise RequestError("following_invalid_response")
        users.extend(data["users"])
        cursor = data.get("page_token")
        if not cursor:
            return users
        if not isinstance(cursor, str) or cursor in pages or len(pages) >= 99:
            raise RequestError("following_invalid_page_token")
        pages.add(cursor)
        query["page_token"] = cursor


def following(session, credentials):
    return len(following_users(session, credentials))


def subscription(channel, credentials, translation_lang=DEFAULT_TRANSLATION_LANG):
    frame = dict(action="subscribe", channel=channel, f="w", id=token_hex(8))
    if channel in PERSONAL:
        frame["access_token"] = credentials.access_token
    elif channel == "twitter_monitor_translation":
        frame["data"] = [{"lang": translation_lang or DEFAULT_TRANSLATION_LANG}]
    else:
        frame["data"] = [{"chain": "sol"}]
    return frame


class Connection:
    def __init__(self, channels, credentials, reconnect, translation_lang=DEFAULT_TRANSLATION_LANG):
        self.session = gmgn_session()
        self.ws = None
        self.pending = set()
        self.buffer = deque(maxlen=256)
        self.server_ms = 0
        self.last_reply = time.monotonic()
        self.next_ping = self.last_reply
        self.heartbeats = 0
        try:
            self.ws = self.session.ws_connect(
                f"{WS_URL}?{urlencode(params(credentials, reconnect))}",
                headers={"Origin": ORIGIN}, timeout=8, allow_redirects=False,
            )
            self.last_reply = self.next_ping = time.monotonic()
            for channel in channels:
                frame = subscription(channel, credentials, translation_lang=translation_lang)
                self.pending.add(frame["id"])
                self.ws.send_json(frame, timeout=3)
            ready_by = time.monotonic() + 12
            while self.pending or not self.heartbeats:
                if time.monotonic() >= ready_by:
                    raise RequestError("subscription_ready_timeout")
                frame = self.receive()
                if frame and payload(frame).get("channel") in channels:
                    if len(self.buffer) == self.buffer.maxlen:
                        raise RequestError("subscription_buffer_full")
                    self.buffer.append(frame)
        except BaseException:
            self.close()
            raise

    def receive(self, max_wait=1):
        now = time.monotonic()
        if now - self.last_reply >= 20:
            raise RequestError("heartbeat_timeout")
        if now >= self.next_ping:
            self.ws.send_json(
                dict(action="heartbeat", client_ts=time.time_ns() // 1_000_000,
                     srv_ts=self.server_ms), timeout=3,
            )
            self.next_ping = now + 5
        try:
            raw, flags = self.ws.recv(timeout=min(max_wait, max(0.01, self.next_ping - now)))
        except WebSocketTimeout:
            return None
        if flags & CurlWsFlag.CLOSE:
            raise RequestError("peer_closed")
        frame = raw.decode("utf-8", errors="replace")
        data = payload(frame)
        records = data.get("data")
        records = records if isinstance(records, list) else []
        if data.get("channel") == "ack":
            for item in records:
                if isinstance(item, dict) and isinstance(item.get("ack_id"), str):
                    self.pending.discard(item["ack_id"])
            return None
        if is_heartbeat(frame):
            for item in [data, *records]:
                if isinstance(item, dict):
                    server_ms = item.get("server_ts", item.get("srv_ts"))
                    if type(server_ms) is int:
                        self.server_ms = server_ms
                        self.last_reply = time.monotonic()
                        self.heartbeats += 1
                        break
            return None
        return frame

    def close(self):
        if self.ws is not None:
            with suppress(Exception):
                self.ws.close(timeout=1)
            with suppress(CurlError):
                self.ws.terminate()
        self.session.close()


class Renewal:
    def __init__(self, store=None):
        self.store = store
        self.pending = None

    def __call__(self, credentials):
        if self.pending is None:
            with gmgn_session() as session:
                self.pending = refresh(session, credentials)
        (self.store or CredentialFile()).save(self.pending)
        updated, self.pending = self.pending, None
        return updated


def error_label(exc):
    # RequestError messages are local constants or numeric HTTP statuses.
    return str(exc) if isinstance(exc, RequestError) else type(exc).__name__


def report_push(frame, channels, stats, seen):
    data = payload(frame)
    channel = data.get("channel")
    if not isinstance(channel, str) or channel not in channels or not isinstance(data.get("data"), list):
        return
    for item in data["data"]:
        if not isinstance(item, dict):
            continue
        # Keep fingerprints only. Do not emit upstream-controlled strings or tweet text.
        digest = sha256(json.dumps(item, sort_keys=True).encode()).hexdigest()
        key = channel, digest
        if key in seen:
            continue
        if len(seen) >= 4096:
            seen.pop(next(iter(seen)))
        seen[key] = None
        stats[channel] += 1
        summaries = tweet_summaries(json.dumps({"channel": CHANNEL, "data": [item]}), time.time())
        summary = next(summaries, None)
        if summary is not None and channel == CHANNEL:
            stats["personal_tweets"] += 1
        log("push", channel=channel, number=stats[channel],
            tweet_time=summary["timestamp"] if summary else None,
            delay_ms=summary["delay_ms"] if summary else None,
            excerpt_length=len(summary["text"]) if summary else None)


def listen(credentials, channels, seconds, refresh_before, check_following, *,
           observer=None, stop=None, store=None, translation_lang=DEFAULT_TRANSLATION_LANG):
    store = store or CredentialFile()
    started = time.monotonic()
    deadline = started + seconds
    log("started", access_expires=timestamp(credentials.expires), seconds=seconds if math.isfinite(seconds) else None)
    stats = Counter()
    seen = {}
    active = candidate = rotation = None
    renewal = Renewal(store)
    retry_ws = retry_refresh = 0
    ws_backoff = refresh_backoff = 1
    replacing = False
    heartbeat_total = 0
    next_report = started + 60
    next_import = started

    def emit(frame):
        if observer is None:
            report_push(frame, channels, stats, seen)
        else:
            observer.publish(frame, credentials)

    def problem(reason):
        if observer is not None:
            observer.problem(reason)

    def report():
        if observer is not None:
            observer.update(credentials, active is not None,
                            heartbeat_total + (active.heartbeats if active else 0), stats)

    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            if check_following and credentials.expires > time.time():
                try:
                    with gmgn_session() as session:
                        log("following", users=following(session, credentials))
                except (RequestError, CurlError, OSError) as exc:
                    stats["errors"] += 1
                    log("following_error", reason=error_label(exc))
            report()
            while (now := time.monotonic()) < deadline and (stop is None or not stop.is_set()):
                # Adopt an import between rotations, so a rotation of the old tokens cannot
                # overwrite it.
                if rotation is None and now >= next_import:
                    next_import = now + 1
                    try:
                        imported = store.adopt()
                    except RequestError as exc:
                        imported = None
                        stats["errors"] += 1
                        log("import_error", reason=error_label(exc))
                    if imported is not None:
                        log("imported", access_expires=timestamp(imported.expires))
                        credentials, renewal = imported, Renewal(store)
                        retry_refresh = retry_ws = 0
                        refresh_backoff = ws_backoff = 1
                        replacing = True
                        problem(None)
                expires = credentials.expires
                if rotation is None and now >= retry_refresh and time.time() >= expires - refresh_before:
                    rotation = pool.submit(renewal, credentials)
                if rotation is not None and rotation.done():
                    try:
                        updated = rotation.result()
                        log("renewed", before=timestamp(expires), after=timestamp(updated.expires),
                            refresh_rotated=updated.refresh_token != credentials.refresh_token)
                        credentials = updated
                        stats["renewals"] += 1
                        problem(None)
                        refresh_backoff = 1
                        replacing = True
                    except Exception as exc:
                        stats["errors"] += 1
                        log("refresh_error", reason=error_label(exc))
                        problem(error_label(exc))
                        retry_refresh = now + refresh_backoff
                        refresh_backoff = min(60, refresh_backoff * 2)
                    rotation = None
                if candidate is None and (active is None or replacing) and now >= retry_ws:
                    if time.time() < credentials.expires:
                        if translation_lang != DEFAULT_TRANSLATION_LANG:
                            candidate = pool.submit(
                                Connection, channels, credentials, bool(stats["connections"]), translation_lang,
                            )
                        else:
                            candidate = pool.submit(Connection, channels, credentials, bool(stats["connections"]))
                        replacing = False
                if candidate is not None and candidate.done():
                    try:
                        connected = candidate.result()
                    except Exception as exc:
                        stats["errors"] += 1
                        log("connection_error", reason=error_label(exc))
                        retry_ws = now + ws_backoff
                        ws_backoff = min(60, ws_backoff * 2)
                        replacing = active is not None
                    else:
                        old, active = active, connected
                        stats["connections"] += 1
                        ws_backoff = 1
                        log("subscribed", connection=stats["connections"], channels=channels,
                            overlap=old is not None, heartbeat=bool(active.heartbeats))
                        if old is not None:
                            drain_until = time.monotonic() + 0.2
                            with suppress(RequestError, CurlError, OSError):
                                while time.monotonic() < drain_until:
                                    frame = old.receive(max_wait=0.03)
                                    if frame is None:
                                        break
                                    emit(frame)
                            heartbeat_total += old.heartbeats
                            old.close()
                        for frame in active.buffer:
                            emit(frame)
                        active.buffer.clear()
                    candidate = None
                if active is None:
                    time.sleep(min(0.2, max(0, deadline - now)))
                else:
                    try:
                        frame = active.receive()
                    except (RequestError, CurlError, OSError) as exc:
                        stats["errors"] += 1
                        log("disconnected", reason=error_label(exc))
                        heartbeat_total += active.heartbeats
                        active.close()
                        active = None
                        retry_ws = now + ws_backoff
                        ws_backoff = min(60, ws_backoff * 2)
                    else:
                        if frame:
                            emit(frame)
                report()
                if observer is None and now >= next_report:
                    log("progress", heartbeats=heartbeat_total + (active.heartbeats if active else 0),
                        **stats)
                    next_report = now + 60
        except KeyboardInterrupt:
            pass
        finally:
            if active is not None:
                heartbeat_total += active.heartbeats
                active.close()
                active = None
            report()
            if candidate is not None:
                with suppress(Exception):
                    candidate.result().close()
    log("finished", seconds=round(time.monotonic() - started, 1),
        peak_rss_mib=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2),
        heartbeats=heartbeat_total, reconnects=max(0, stats["connections"] - 1),
        **{key: stats[key] for key in ("connections", "renewals", "errors", "personal_tweets", *channels)})
    return int(not stats["connections"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=float, default=30)
    parser.add_argument("--refresh-before", type=int, default=300, metavar="SECONDS")
    parser.add_argument("--public", action="append", choices=PUBLIC, default=[])
    parser.add_argument("--translation-lang", default=DEFAULT_TRANSLATION_LANG)
    parser.add_argument("--check-following", action="store_true")
    args = parser.parse_args()
    if not math.isfinite(args.minutes) or args.minutes <= 0 or not 1 <= args.refresh_before <= 900:
        parser.error("minutes must be finite and positive and refresh-before must be 1–900")
    try:
        store = CredentialFile()
        with store.lock():
            credentials = store.current()
            return listen(credentials, PERSONAL + tuple(dict.fromkeys(args.public)),
                          args.minutes * 60, args.refresh_before, args.check_following,
                          translation_lang=args.translation_lang)
    except Exception as exc:
        log("fatal", reason=error_label(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
