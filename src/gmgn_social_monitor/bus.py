"""Loopback-only X event bus backed by the GMGN personal WebSocket."""
import asyncio
from collections import Counter
from contextlib import suppress
import inspect
import json
import os
from pathlib import Path
import resource
import socket
from threading import Event, Lock, Thread
import time

from aiohttp import web

from gmgn_social_monitor.credentials import CredentialFile, RequestError, expiry
from gmgn_social_monitor.events import (
    DEFAULT_TRANSLATION_SCOPE, TRANSLATION_CHANNEL, EventBuffer, Filters, ReplayGap,
    TranslationCorrelator, normalize, parse_translation_scope, redact_record,
)
from gmgn_social_monitor.following import (
    DEFAULT_CHAIN, DEFAULT_COLOR, DEFAULT_PLATFORM, FollowingError,
    delete_remark, export_following_backup, follow_user, get_quota,
    import_following, list_following_enriched, list_remarks, normalize_chain,
    normalize_platform, restore_following_backup, search_users, set_remark,
    unfollow_user,
)
from gmgn_social_monitor.listener import (
    DEFAULT_TRANSLATION_LANG, PERSONAL, PUBLIC, error_label, following_users, gmgn_session, listen, log,
)
from gmgn_social_monitor.protocol import payload

HOST = "127.0.0.1"
PORT = 3785  # override with GMGN_BUS_PORT
PING_INTERVAL = 15
FOLLOWING_TTL = 60
DETAILS_TTL = 30
DEFAULT_MAX_SUBSCRIBERS = 64
DEFAULT_SUMMARY_INTERVAL = 300
REFRESH_EXPIRING_SOON_SEC = 3 * 86400
SESSION_MAX_USES = 200
SESSION_MAX_AGE_SEC = 600.0
SESSION_POOL_SIZE = 4
BUS = web.AppKey("bus")


def current_rss_mib():
    try:
        pages = int(Path("/proc/self/statm").read_text(encoding="ascii").split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)
    except (OSError, ValueError, IndexError, AttributeError):
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def sd_notify(state):
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return False
    if address.startswith("@"):
        address = "\0" + address[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.sendto(state.encode("utf-8"), address)
        return True
    except OSError:
        return False


class _SessionPool:
    """Bounded pool of reusable curl_cffi sessions with age/use rotation."""

    def __init__(self, factory=gmgn_session, max_size=SESSION_POOL_SIZE,
                 max_uses=SESSION_MAX_USES, max_age=SESSION_MAX_AGE_SEC):
        self._factory = factory
        self._max_size = max_size
        self._max_uses = max_uses
        self._max_age = max_age
        self._lock = Lock()
        self._idle = []
        self._closed = False

    def _acquire(self):
        now = time.monotonic()
        with self._lock:
            while self._idle:
                session, uses, created = self._idle.pop()
                if uses < self._max_uses and now - created < self._max_age:
                    return session, uses + 1, created
                with suppress(Exception):
                    session.close()
        return self._factory(), 1, now

    def _release(self, session, uses, created, healthy):
        now = time.monotonic()
        keep = healthy and uses < self._max_uses and now - created < self._max_age
        with self._lock:
            if keep and not self._closed and len(self._idle) < self._max_size:
                self._idle.append((session, uses, created))
                return
        with suppress(Exception):
            session.close()

    def run(self, fn, *args, **kwargs):
        session, uses, created = self._acquire()
        healthy = False
        try:
            result = fn(session, *args, **kwargs)
            healthy = True
            return result
        except FollowingError:
            # Application-level API error: the underlying TLS session is still healthy.
            healthy = True
            raise
        finally:
            self._release(session, uses, created, healthy)

    def close(self):
        with self._lock:
            self._closed = True
            sessions, self._idle = self._idle, []
        for session, _, _ in sessions:
            with suppress(Exception):
                session.close()


def load_credentials():
    return CredentialFile().current()


def load_following(credentials):
    with gmgn_session() as session:
        return following_users(session, credentials)


def _default_following_ops(pool=None):
    def run(fn, credentials, *args, **kwargs):
        if pool is not None:
            return pool.run(fn, credentials, *args, **kwargs)
        with gmgn_session() as session:
            return fn(session, credentials, *args, **kwargs)

    return {
        "details": lambda creds: run(list_following_enriched, creds),
        "search": lambda creds, query, exact, limit: run(search_users, creds, query, exact=exact, limit=limit),
        "remarks": lambda creds: run(list_remarks, creds),
        "quota": lambda creds, chain: run(get_quota, creds, chain=chain),
        "follow": lambda creds, handle, platform, chain, uid: run(
            follow_user, creds, handle, platform=platform, chain=chain, twitter_user_id=uid,
        ),
        "import": lambda creds, handles: run(import_following, creds, handles),
        "unfollow": lambda creds, handle, platform, chain, uid: run(
            unfollow_user, creds, handle, platform=platform, chain=chain, twitter_user_id=uid,
        ),
        "set_remark": lambda creds, handle, remark, platform, color: run(
            set_remark, creds, handle, remark, platform=platform, color=color,
        ),
        "delete_remark": lambda creds, handle, platform: run(
            delete_remark, creds, handle, platform=platform,
        ),
        "export": lambda creds: run(export_following_backup, creds),
        "restore": lambda creds, backup, chain, dry_run: run(
            restore_following_backup, creds, backup, chain=chain, dry_run=dry_run,
        ),
    }


class Bus:
    def __init__(self, buffer=None, fetch_following=load_following, following_ops=None,
                 translation_scope=DEFAULT_TRANSLATION_SCOPE, *,
                 max_subscribers=DEFAULT_MAX_SUBSCRIBERS, state_file=None,
                 on_auth_failure=None):
        self.buffer = buffer if buffer is not None else EventBuffer()
        self._session_pool = _SessionPool()
        if fetch_following is load_following:
            self.fetch_following = lambda creds: self._session_pool.run(following_users, creds)
        else:
            self.fetch_following = fetch_following
        self.following_ops = {**_default_following_ops(self._session_pool), **(following_ops or {})}
        self.translations = TranslationCorrelator(scope=translation_scope)
        self.max_subscribers = max(1, int(max_subscribers))
        self.state_file = state_file
        self._on_auth_failure = on_auth_failure
        self.started = time.monotonic()
        self.changed = asyncio.Event()
        self.closing = False
        self.subscribers = 0
        self.credentials = None
        self.credentials_error = None
        self.reauth_required = False
        self.last_event_ts = None
        self.last_renewal_ts = None
        self.last_error_ts = None
        self.last_error = None
        self.upstream_last_beat = None
        self.channel_counts = Counter()
        self.replay_gaps = 0
        self.dropped_events = 0
        self.status = dict(ws_connected=False, heartbeats=0, connections=0,
                           reconnects=0, errors=0, renewals=0)
        self.following_lock = asyncio.Lock()
        self.following_cache = None
        self.following_at = 0.0
        self.details_cache = None
        self.details_at = 0.0

    def close(self):
        self._session_pool.close()

    def wake(self):
        previous, self.changed = self.changed, asyncio.Event()
        previous.set()

    def publish(self, event):
        if event.get("channel") == TRANSLATION_CHANNEL or event.get("event_type") == "translation":
            resolved = self.translations.handle_translation(event)
            if resolved is not None and self.buffer.add(resolved) is not None:
                self.channel_counts[resolved.get("channel", TRANSLATION_CHANNEL)] += 1
                self.last_event_ts = time.time()
                self.wake()
            return
        record = self.buffer.add(event)
        woke = False
        if record is not None:
            self.channel_counts[record.channel] += 1
            self.last_event_ts = time.time()
            woke = True
        for pending in self.translations.record_source(event, seq=record.seq if record is not None else None):
            if self.buffer.add(pending) is not None:
                self.channel_counts[pending.get("channel", TRANSLATION_CHANNEL)] += 1
                self.last_event_ts = time.time()
                woke = True
        if woke:
            self.wake()

    def health(self):
        current = self.credentials
        self.translations.prune()

        def remaining(token):
            try:
                return max(0, int(expiry(token) - time.time()))
            except RequestError:
                return None

        if self.status["ws_connected"]:
            status = "ok"
        elif self.reauth_required:
            status = "reauth_required"
        else:
            status = "degraded" if current else "awaiting_credentials"
        now = time.time()
        mono = time.monotonic()
        at_remaining = remaining(current.access_token) if current else None
        rt_remaining = remaining(current.refresh_token) if current else None
        return {
            "status": status, "credentials_error": self.credentials_error,
            "reauth_required": self.reauth_required,
            "auth_mode": ("dpop" if current.dpop_jwk else "legacy") if current else None,
            "uptime_sec": int(mono - self.started), **self.status,
            "subscribers": self.subscribers, "buffered_events": len(self.buffer.records),
            **self.buffer.bounds(),
            "channel_counts": dict(self.channel_counts),
            "replay_gaps": self.replay_gaps,
            "dropped_events": self.dropped_events,
            "last_event_ts": round(self.last_event_ts, 3) if self.last_event_ts is not None else None,
            "last_event_age_sec": max(0, int(now - self.last_event_ts)) if self.last_event_ts is not None else None,
            "last_renewal_ts": round(self.last_renewal_ts, 3) if self.last_renewal_ts is not None else None,
            "last_error_ts": round(self.last_error_ts, 3) if self.last_error_ts is not None else None,
            "last_error": self.last_error,
            "upstream_alive_age_sec": (
                max(0, int(mono - self.upstream_last_beat)) if self.upstream_last_beat is not None else None
            ),
            "rss_mib": round(current_rss_mib(), 2),
            "translation_scope": self.translations.scope,
            "translations_matched": self.translations.matched,
            "translations_dropped": self.translations.dropped,
            "access_token_expires_in_sec": at_remaining,
            "refresh_token_expires_in_sec": rt_remaining,
            "refresh_token_expiring_soon": bool(
                rt_remaining is not None and rt_remaining < REFRESH_EXPIRING_SOON_SEC
            ),
        }

    def _require_credentials(self):
        current = self.credentials
        if current is None:
            raise web.HTTPServiceUnavailable(text="Upstream credentials unavailable")
        return current

    def _invalidate_following_cache(self):
        self.following_cache = None
        self.following_at = 0.0
        self.details_cache = None
        self.details_at = 0.0

    def _maybe_trigger_refresh(self, exc):
        if isinstance(exc, FollowingError) and exc.reason.endswith("_http_401"):
            if self._on_auth_failure is not None:
                self._on_auth_failure()

    async def _run_op(self, op_name, *args):
        current = self._require_credentials()
        try:
            return current, await asyncio.to_thread(self.following_ops[op_name], current, *args)
        except FollowingError as exc:
            self._maybe_trigger_refresh(exc)
            raise

    async def following(self, force, details=False):
        requested = time.monotonic()
        async with self.following_lock:
            if details:
                if self.details_cache is not None and (
                    self.details_at >= requested or
                    (not force and requested - self.details_at < DETAILS_TTL)
                ):
                    return self.details_cache
                current, users = await self._run_op("details")
                clean = redact_record(users, current.secrets)
                self.details_cache = {"users": clean, "count": len(clean)}
                self.details_at = time.monotonic()
                return self.details_cache
            if self.following_cache is not None and (
                self.following_at >= requested or
                (not force and requested - self.following_at < FOLLOWING_TTL)
            ):
                return self.following_cache
            current = self._require_credentials()
            try:
                users = await asyncio.to_thread(self.fetch_following, current)
            except RequestError as exc:
                if str(exc).endswith("_http_401") and self._on_auth_failure is not None:
                    self._on_auth_failure()
                raise web.HTTPBadGateway(text="Unable to refresh GMGN following list") from None
            except Exception:
                raise web.HTTPBadGateway(text="Unable to refresh GMGN following list") from None
            clean = redact_record(users, current.secrets)
            self.following_cache = {"users": clean, "count": len(clean)}
            self.following_at = time.monotonic()
            return self.following_cache

    async def search_following(self, query, exact=False, limit=20):
        current, users = await self._run_op("search", query, exact, limit)
        clean = redact_record(users, current.secrets)
        return {"users": clean, "count": len(clean)}

    async def remarks(self):
        current, items = await self._run_op("remarks")
        clean = redact_record(items, current.secrets)
        return {"remarks": clean, "count": len(clean)}

    async def quota(self, chain=DEFAULT_CHAIN):
        current, data = await self._run_op("quota", chain)
        return redact_record(data, current.secrets)

    async def follow(self, body):
        if not isinstance(body, dict):
            raise FollowingError("invalid_body", 400)
        async with self.following_lock:
            if "handles" in body:
                if "handle" in body or "remark" in body:
                    raise FollowingError("invalid_body", 400)
                current, result = await self._run_op("import", body["handles"])
            else:
                handle = body.get("handle")
                platform = normalize_platform(body.get("platform", DEFAULT_PLATFORM))
                chain = normalize_chain(body.get("chain", DEFAULT_CHAIN))
                uid = body.get("twitter_user_id")
                current, result = await self._run_op("follow", handle, platform, chain, uid)
                remark = body.get("remark")
                if isinstance(remark, str) and remark.strip():
                    color = body.get("color", DEFAULT_COLOR)
                    _, result["remark_result"] = await self._run_op(
                        "set_remark", result["handle"], remark, platform, color,
                    )
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def unfollow(self, handle, *, platform=DEFAULT_PLATFORM, chain=DEFAULT_CHAIN, twitter_user_id=None):
        async with self.following_lock:
            current, result = await self._run_op("unfollow", handle, platform, chain, twitter_user_id)
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def update_remark(self, handle, body):
        if not isinstance(body, dict):
            raise FollowingError("invalid_body", 400)
        remark = body.get("remark")
        platform = normalize_platform(body.get("platform", DEFAULT_PLATFORM))
        color = body.get("color", DEFAULT_COLOR)
        async with self.following_lock:
            current, result = await self._run_op("set_remark", handle, remark, platform, color)
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def remove_remark(self, handle, *, platform=DEFAULT_PLATFORM):
        async with self.following_lock:
            current, result = await self._run_op("delete_remark", handle, platform)
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def export_following(self):
        current, data = await self._run_op("export")
        return redact_record(data, current.secrets)

    async def restore_following(self, backup, *, chain=DEFAULT_CHAIN, dry_run=False):
        async with self.following_lock:
            current, result = await self._run_op("restore", backup, chain, dry_run)
            if not dry_run:
                self._invalidate_following_cache()
            return redact_record(result, current.secrets)


class Upstream:
    def __init__(self, bus, channels, translation_lang=DEFAULT_TRANSLATION_LANG):
        self.bus = bus
        self.channels = channels
        self.translation_lang = translation_lang
        self.loop = asyncio.get_running_loop()
        self.stop = Event()
        self.force_refresh = Event()
        self.thread = Thread(target=self.run, name="gmgn-upstream", daemon=True)
        self._lock = Lock()
        self.totals = dict(heartbeats=0, connections=0, errors=0, renewals=0)
        self._last_combined = dict(self.totals)
        if self.bus._on_auth_failure is None:
            self.bus._on_auth_failure = self.request_refresh

    def request_refresh(self):
        self.force_refresh.set()

    def beat(self, ts=None):
        now = time.monotonic() if ts is None else ts
        self.bus.upstream_last_beat = now

    def _safe_call(self, fn):
        if self.loop.is_closed():
            return
        with suppress(RuntimeError):
            self.loop.call_soon_threadsafe(fn)

    def update(self, credentials, connected, heartbeats, stats):
        values = dict(heartbeats=heartbeats, connections=stats["connections"],
                      errors=stats["errors"], renewals=stats["renewals"])
        with self._lock:
            combined = {key: self.totals[key] + value for key, value in values.items()}
            self._last_combined = dict(combined)

        def apply():
            if self.bus.credentials is not None and self.bus.credentials.device_id != credentials.device_id:
                self.bus._invalidate_following_cache()
            self.bus.credentials = credentials
            self.bus.status = dict(ws_connected=connected,
                                   reconnects=max(0, combined["connections"] - 1), **combined)
        self._safe_call(apply)

    def problem(self, reason):
        ts = time.time() if reason else None

        def apply():
            self.bus.credentials_error = reason
            if reason:
                self.bus.last_error = reason
                self.bus.last_error_ts = ts
        self._safe_call(apply)

    def set_reauth(self, required, reason):
        ts = time.time() if required and reason else None

        def apply():
            self.bus.reauth_required = bool(required)
            if required and reason:
                self.bus.credentials_error = reason
                self.bus.last_error = reason
                self.bus.last_error_ts = ts
        self._safe_call(apply)

    def record_renewal(self):
        ts = time.time()

        def apply():
            self.bus.last_renewal_ts = ts
        self._safe_call(apply)

    def record_error(self, reason):
        ts = time.time()

        def apply():
            self.bus.last_error = reason
            self.bus.last_error_ts = ts
        self._safe_call(apply)

    def publish(self, frame, credentials):
        if self.stop.is_set() or self.loop.is_closed():
            return
        data = payload(frame)
        channel = data.get("channel")
        records = data.get("data")
        if channel not in self.channels or not isinstance(records, list):
            return
        secrets = credentials.secrets
        received_at = time.time()

        async def deliver(event):
            self.bus.publish(event)

        for item in records:
            if isinstance(item, dict) and not self.stop.is_set():
                try:
                    event = normalize(channel, item, received_at, secrets)
                except (ValueError, RecursionError, OverflowError):
                    continue
                # Apply backpressure between threads, so a burst cannot queue an
                # unbounded backlog of raw frames on the event loop.
                try:
                    future = asyncio.run_coroutine_threadsafe(deliver(event), self.loop)
                    future.result(timeout=5)
                except (TimeoutError, asyncio.CancelledError, RuntimeError) as exc:
                    if not self.stop.is_set():
                        log("publish_dropped", channel=channel, reason=type(exc).__name__)
                        def bump():
                            self.bus.dropped_events += 1
                        self._safe_call(bump)
                    if isinstance(exc, RuntimeError):
                        return

    RETRY = 5

    def _invoke_listen(self, credentials):
        kwargs = dict(observer=self, stop=self.stop)
        if self.translation_lang != DEFAULT_TRANSLATION_LANG:
            kwargs["translation_lang"] = self.translation_lang
        try:
            sig = inspect.signature(listen)
            if "force_refresh" in sig.parameters:
                kwargs["force_refresh"] = self.force_refresh
        except (TypeError, ValueError):
            pass
        listen(credentials, self.channels, float("inf"), 300, False, **kwargs)

    def run(self):
        last = None
        while not self.stop.is_set():
            self.beat()
            try:
                credentials = load_credentials()
                last = None
                self.problem(None)
                self.set_reauth(False, None)
                self._invoke_listen(credentials)
                with self._lock:
                    self.totals = dict(self._last_combined)
            except Exception as exc:
                # Waiting for an import retries every few seconds; log each new reason once.
                reason = error_label(exc)
                if reason != last:
                    log("upstream_error", reason=reason)
                    last = reason
                if isinstance(exc, RequestError):
                    self.problem(reason)
                else:
                    self.record_error(reason)
                with self._lock:
                    self.totals = dict(self._last_combined)
                    self.totals["errors"] += 1
                    snapshot = dict(self.totals)
                    self._last_combined = dict(snapshot)
                self._safe_call(lambda snap=snapshot: self.failed(snap))
                self.stop.wait(self.RETRY)

    def failed(self, snapshot=None):
        if snapshot is None:
            with self._lock:
                for key in self.totals:
                    self.totals[key] = max(self.totals[key], self.bus.status[key] + int(key == "errors"))
                snapshot = dict(self.totals)
                self._last_combined = dict(snapshot)
        self.bus.status.update(
            snapshot,
            ws_connected=False,
            reconnects=max(0, snapshot["connections"] - 1),
        )


def number(query, key, default=None):
    value = query.get(key)
    if value is None:
        return default
    if not value.isascii() or not value.isdecimal() or len(value) > 16:
        raise web.HTTPBadRequest(text=f"Invalid {key}")
    return int(value)


def gap_response(bus):
    bus.replay_gaps += 1
    return web.json_response({"error": "replay_gap", **bus.buffer.bounds()}, status=409)


async def recent(request):
    bus = request.app[BUS]
    filters = Filters.from_query(request.query)
    limit = min(500, number(request.query, "limit", 50))
    if limit < 1:
        raise web.HTTPBadRequest(text="Invalid limit")
    cursor = number(request.query, "after_seq")
    try:
        items = (bus.buffer.recent(filters, limit) if cursor is None
                 else bus.buffer.after(cursor, filters, limit))
    except ReplayGap:
        return gap_response(bus)
    response = web.StreamResponse(headers={"Content-Type": "application/json"})
    bounds = json.dumps(bus.buffer.bounds(), separators=(",", ":")).encode()
    await response.prepare(request)
    await response.write(b'{"events":[')
    for index, item in enumerate(items):
        await response.write((b"," if index else b"") + item.json())
    await response.write(b"]," + bounds[1:])
    return response


async def stream(request, websocket):
    bus = request.app[BUS]
    if bus.subscribers >= bus.max_subscribers:
        return web.json_response(
            {"error": "too_many_subscribers", "max_subscribers": bus.max_subscribers},
            status=503,
        )
    cursor = number(request.query, "after_seq", bus.buffer.seq)
    if (cursor and cursor < bus.buffer.floor) or cursor > bus.buffer.seq:
        return gap_response(bus)
    filters = Filters.from_query(request.query)
    reader = None
    if websocket:
        response = web.WebSocketResponse(heartbeat=PING_INTERVAL, max_msg_size=4096)
        await response.prepare(request)

        async def read():
            try:
                async for _ in response:
                    pass
            finally:
                bus.wake()

        reader = asyncio.create_task(read())
    else:
        response = web.StreamResponse(headers={
            "Content-Type": "text/event-stream", "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        })
        await response.prepare(request)

    bus.subscribers += 1
    try:
        if not websocket:
            await asyncio.wait_for(response.write(b": connected\n\n"), 5)
        while not bus.closing and not (reader and reader.done()):
            changed = bus.changed
            latest = bus.buffer.seq
            try:
                items = bus.buffer.after(cursor, filters, 32)
            except ReplayGap:
                bus.replay_gaps += 1
                if websocket:
                    await response.close(code=1013, message=b"replay_gap")
                else:
                    info = json.dumps({"error": "replay_gap", **bus.buffer.bounds()}).encode()
                    await asyncio.wait_for(response.write(b"event: replay_gap\ndata: " + info + b"\n\n"), 5)
                break
            for item in items:
                wire = item.json()
                if websocket:
                    await asyncio.wait_for(response.send_str(wire.decode()), 5)
                else:
                    await asyncio.wait_for(response.write(
                        f"id: {item.seq}\ndata: ".encode() + wire + b"\n\n"), 5)
            cursor = items[-1].seq if len(items) == 32 else latest
            if items:
                continue
            try:
                await asyncio.wait_for(changed.wait(), PING_INTERVAL)
            except TimeoutError:
                if not websocket:
                    await asyncio.wait_for(response.write(b": heartbeat\n\n"), 5)
    except (ConnectionError, TimeoutError):
        pass
    finally:
        bus.subscribers -= 1
        if reader:
            reader.cancel()
            with suppress(asyncio.CancelledError, ConnectionError):
                await reader
    return response


async def events(request):
    # EventSource automatically supplies a last-event ID on reconnection.
    last_id = request.headers.get("Last-Event-ID")
    if last_id:
        query = request.rel_url.query.copy()
        query["after_seq"] = last_id
        request = request.clone(rel_url=request.rel_url.with_query(query))
    return await stream(request, False)


async def websocket(request):
    return await stream(request, True)


async def health(request):
    return web.json_response(request.app[BUS].health())


async def _json_body(request):
    try:
        return await request.json()
    except (ValueError, UnicodeDecodeError):
        raise FollowingError("invalid_json", 400) from None


def _following_error_response(exc):
    if isinstance(exc, FollowingError):
        return web.json_response({"error": exc.reason}, status=exc.status)
    return web.json_response({"error": "upstream_error"}, status=502)


async def following_api(request):
    try:
        return web.json_response(await request.app[BUS].following(
            request.query.get("refresh") == "1",
            details=request.query.get("details") == "1",
        ))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_search_api(request):
    try:
        query = request.query.get("handle", "")
        exact = request.query.get("exact") == "1"
        limit = number(request.query, "limit", 20)
        return web.json_response(await request.app[BUS].search_following(query, exact=exact, limit=limit))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_remarks_api(request):
    try:
        return web.json_response(await request.app[BUS].remarks())
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_quota_api(request):
    try:
        chain = normalize_chain(request.query.get("chain"))
        return web.json_response(await request.app[BUS].quota(chain=chain))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_add_api(request):
    try:
        body = await _json_body(request)
        return web.json_response(await request.app[BUS].follow(body))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_remove_api(request):
    try:
        handle = request.match_info["handle"]
        platform = normalize_platform(request.query.get("platform"))
        chain = normalize_chain(request.query.get("chain"))
        uid = request.query.get("twitter_user_id")
        return web.json_response(await request.app[BUS].unfollow(
            handle, platform=platform, chain=chain, twitter_user_id=uid,
        ))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_remark_put_api(request):
    try:
        handle = request.match_info["handle"]
        body = await _json_body(request)
        return web.json_response(await request.app[BUS].update_remark(handle, body))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_remark_delete_api(request):
    try:
        handle = request.match_info["handle"]
        platform = normalize_platform(request.query.get("platform"))
        return web.json_response(await request.app[BUS].remove_remark(handle, platform=platform))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_export_api(request):
    try:
        return web.json_response(await request.app[BUS].export_following())
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


async def following_restore_api(request):
    try:
        body = await _json_body(request)
        chain = normalize_chain(request.query.get("chain"))
        dry_run = request.query.get("dry_run") == "1"
        return web.json_response(await request.app[BUS].restore_following(body, chain=chain, dry_run=dry_run))
    except web.HTTPException:
        raise
    except Exception as exc:
        return _following_error_response(exc)


@web.middleware
async def loopback_requests(request, handler):
    # Reject DNS rebinding and cross-origin browser requests to loopback endpoints.
    host = request.host.partition(":")[0]
    origin = request.headers.get("Origin")
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if (
        host not in {HOST, "localhost"}
        or (origin and origin != f"http://{request.host}")
        or fetch_site == "cross-site"
    ):
        raise web.HTTPForbidden()
    return await handler(request)


def _watchdog_interval_sec():
    raw = os.environ.get("WATCHDOG_USEC", "").strip()
    if not raw or not raw.isascii() or not raw.isdecimal():
        return None
    usec = int(raw)
    if usec <= 0:
        return None
    return max(1.0, usec / 2_000_000)


def _upstream_healthy_for_watchdog(bus, has_upstream, max_stale):
    if not has_upstream:
        return True
    if bus.upstream_last_beat is None:
        return time.monotonic() - bus.started <= max_stale
    return time.monotonic() - bus.upstream_last_beat <= max_stale


def make_app(bus=None, channels=None, translation_lang=DEFAULT_TRANSLATION_LANG, *,
             summary_interval=0, enable_sd_notify=False):
    app = web.Application(middlewares=[loopback_requests])
    bus_obj = bus if bus is not None else Bus()
    app[BUS] = bus_obj
    app.add_routes([
        web.get("/events", events),
        web.get("/ws", websocket),
        web.get("/api/recent", recent),
        web.get("/api/health", health),
        web.get("/api/following", following_api),
        web.post("/api/following", following_add_api),
        web.get("/api/following/search", following_search_api),
        web.get("/api/following/remarks", following_remarks_api),
        web.get("/api/following/quota", following_quota_api),
        web.get("/api/following/export", following_export_api),
        web.post("/api/following/restore", following_restore_api),
        web.delete("/api/following/{handle}", following_remove_api),
        web.put("/api/following/{handle}/remark", following_remark_put_api),
        web.delete("/api/following/{handle}/remark", following_remark_delete_api),
    ])

    async def shutdown(app):
        if enable_sd_notify:
            sd_notify("STOPPING=1")
        app[BUS].closing = True
        app[BUS].wake()

    app.on_shutdown.append(shutdown)

    async def lifecycle_context(app):
        b = app[BUS]
        if b.state_file:
            if b.buffer.load_snapshot(b.state_file):
                log("state_loaded", buffered_events=len(b.buffer.records), **b.buffer.bounds())
            elif os.path.exists(b.state_file):
                log("state_load_skipped", reason="invalid_snapshot")
        tasks = []
        if enable_sd_notify:
            sd_notify("READY=1")
            wd_interval = _watchdog_interval_sec()
            if wd_interval is not None:
                max_stale = max(60.0, wd_interval * 3.0)

                async def watchdog_loop():
                    while not b.closing:
                        if _upstream_healthy_for_watchdog(b, channels is not None, max_stale):
                            sd_notify("WATCHDOG=1")
                        await asyncio.sleep(wd_interval)

                tasks.append(asyncio.create_task(watchdog_loop()))
        if summary_interval and summary_interval > 0:
            async def summary_loop():
                while not b.closing:
                    await asyncio.sleep(summary_interval)
                    if b.closing:
                        break
                    h = b.health()
                    log(
                        "summary",
                        status=h["status"],
                        rss_mib=h["rss_mib"],
                        ws_connected=h["ws_connected"],
                        subscribers=h["subscribers"],
                        buffered_events=h["buffered_events"],
                        channel_counts=h["channel_counts"],
                        translations_matched=h["translations_matched"],
                        translations_dropped=h["translations_dropped"],
                        replay_gaps=h["replay_gaps"],
                        dropped_events=h["dropped_events"],
                        errors=h["errors"],
                        renewals=h["renewals"],
                        access_token_expires_in_sec=h["access_token_expires_in_sec"],
                        refresh_token_expires_in_sec=h["refresh_token_expires_in_sec"],
                        refresh_token_expiring_soon=h["refresh_token_expiring_soon"],
                    )

            tasks.append(asyncio.create_task(summary_loop()))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
            if b.state_file:
                try:
                    b.buffer.save_snapshot(b.state_file)
                    log("state_saved", buffered_events=len(b.buffer.records), **b.buffer.bounds())
                except OSError:
                    log("state_save_error", reason="io_error")
            b.close()

    app.cleanup_ctx.append(lifecycle_context)

    if channels is not None:
        async def upstream_context(app):
            upstream = Upstream(app[BUS], channels, translation_lang=translation_lang)
            upstream.thread.start()
            yield
            upstream.stop.set()
            await asyncio.to_thread(upstream.thread.join, 25)

        app.cleanup_ctx.append(upstream_context)
    return app


def _int_env(name, default, minimum, maximum):
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise SystemExit(f"Invalid {name}") from None
    if not minimum <= value <= maximum:
        raise SystemExit(f"Invalid {name}")
    return value


def main():
    public = tuple(dict.fromkeys(part.strip() for part in os.getenv("GMGN_PUBLIC_CHANNELS", "").split(",")
                                if part.strip()))
    if any(channel not in PUBLIC for channel in public):
        raise SystemExit("Invalid GMGN_PUBLIC_CHANNELS")
    translation_lang = os.getenv("GMGN_TRANSLATION_LANG", DEFAULT_TRANSLATION_LANG).strip() or DEFAULT_TRANSLATION_LANG
    try:
        translation_scope = parse_translation_scope(os.getenv("GMGN_TRANSLATION_SCOPE"))
    except ValueError:
        raise SystemExit("Invalid GMGN_TRANSLATION_SCOPE") from None
    port = _int_env("GMGN_BUS_PORT", PORT, 1, 65535)
    max_subscribers = _int_env("GMGN_MAX_SUBSCRIBERS", DEFAULT_MAX_SUBSCRIBERS, 1, 4096)
    summary_interval = _int_env("GMGN_SUMMARY_INTERVAL", DEFAULT_SUMMARY_INTERVAL, 0, 86400)
    state_file = os.getenv("GMGN_STATE_FILE", "").strip() or None
    store = CredentialFile()
    store.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with store.lock():
        web.run_app(
            make_app(
                Bus(
                    translation_scope=translation_scope,
                    max_subscribers=max_subscribers,
                    state_file=state_file,
                ),
                channels=PERSONAL + public,
                translation_lang=translation_lang,
                summary_interval=summary_interval,
                enable_sd_notify=True,
            ),
            host=HOST, port=port, access_log=None, handler_cancellation=True, print=None,
        )


if __name__ == "__main__":
    main()
