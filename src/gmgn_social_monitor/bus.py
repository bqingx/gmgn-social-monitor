"""Loopback-only X event bus backed by the GMGN personal WebSocket."""
import asyncio
from contextlib import suppress
import json
import os
from threading import Event, Thread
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
BUS = web.AppKey("bus")


def load_credentials():
    return CredentialFile().current()


def load_following(credentials):
    with gmgn_session() as session:
        return following_users(session, credentials)


def _default_following_ops():
    def run(fn, credentials, *args, **kwargs):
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
                 translation_scope=DEFAULT_TRANSLATION_SCOPE):
        self.buffer = buffer if buffer is not None else EventBuffer()
        self.fetch_following = fetch_following
        self.following_ops = {**_default_following_ops(), **(following_ops or {})}
        self.translations = TranslationCorrelator(scope=translation_scope)
        self.started = time.monotonic()
        self.changed = asyncio.Event()
        self.closing = False
        self.subscribers = 0
        self.credentials = None
        self.credentials_error = None
        self.last_event_ts = None
        self.status = dict(ws_connected=False, heartbeats=0, connections=0,
                           reconnects=0, errors=0, renewals=0)
        self.following_lock = asyncio.Lock()
        self.following_cache = None
        self.following_at = 0.0

    def wake(self):
        previous, self.changed = self.changed, asyncio.Event()
        previous.set()

    def publish(self, event):
        if event.get("channel") == TRANSLATION_CHANNEL or event.get("event_type") == "translation":
            resolved = self.translations.handle_translation(event)
            if resolved is not None and self.buffer.add(resolved) is not None:
                self.last_event_ts = time.time()
                self.wake()
            return
        record = self.buffer.add(event)
        woke = False
        if record is not None:
            self.last_event_ts = time.time()
            woke = True
        for pending in self.translations.record_source(event, seq=record.seq if record is not None else None):
            if self.buffer.add(pending) is not None:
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
        else:
            status = "degraded" if current else "awaiting_credentials"
        now = time.time()
        return {
            "status": status, "credentials_error": self.credentials_error,
            "auth_mode": ("dpop" if current.dpop_jwk else "legacy") if current else None,
            "uptime_sec": int(time.monotonic() - self.started), **self.status,
            "subscribers": self.subscribers, "buffered_events": len(self.buffer.records),
            **self.buffer.bounds(),
            "last_event_ts": round(self.last_event_ts, 3) if self.last_event_ts is not None else None,
            "last_event_age_sec": max(0, int(now - self.last_event_ts)) if self.last_event_ts is not None else None,
            "translation_scope": self.translations.scope,
            "translations_matched": self.translations.matched,
            "translations_dropped": self.translations.dropped,
            "access_token_expires_in_sec": remaining(current.access_token) if current else None,
            "refresh_token_expires_in_sec": remaining(current.refresh_token) if current else None,
        }

    def _require_credentials(self):
        current = self.credentials
        if current is None:
            raise web.HTTPServiceUnavailable(text="Upstream credentials unavailable")
        return current

    def _invalidate_following_cache(self):
        self.following_cache = None
        self.following_at = 0.0

    async def following(self, force, details=False):
        if details:
            current = self._require_credentials()
            users = await asyncio.to_thread(self.following_ops["details"], current)
            clean = redact_record(users, current.secrets)
            return {"users": clean, "count": len(clean)}
        requested = time.monotonic()
        async with self.following_lock:
            if self.following_cache is not None and (
                self.following_at >= requested or
                (not force and requested - self.following_at < FOLLOWING_TTL)
            ):
                return self.following_cache
            current = self._require_credentials()
            try:
                users = await asyncio.to_thread(self.fetch_following, current)
            except Exception:
                raise web.HTTPBadGateway(text="Unable to refresh GMGN following list") from None
            clean = redact_record(users, current.secrets)
            self.following_cache = {"users": clean, "count": len(clean)}
            self.following_at = time.monotonic()
            return self.following_cache

    async def search_following(self, query, exact=False, limit=20):
        current = self._require_credentials()
        users = await asyncio.to_thread(self.following_ops["search"], current, query, exact, limit)
        clean = redact_record(users, current.secrets)
        return {"users": clean, "count": len(clean)}

    async def remarks(self):
        current = self._require_credentials()
        items = await asyncio.to_thread(self.following_ops["remarks"], current)
        clean = redact_record(items, current.secrets)
        return {"remarks": clean, "count": len(clean)}

    async def quota(self, chain=DEFAULT_CHAIN):
        current = self._require_credentials()
        data = await asyncio.to_thread(self.following_ops["quota"], current, chain)
        return redact_record(data, current.secrets)

    async def follow(self, body):
        if not isinstance(body, dict):
            raise FollowingError("invalid_body", 400)
        async with self.following_lock:
            current = self._require_credentials()
            if "handles" in body:
                if "handle" in body or "remark" in body:
                    raise FollowingError("invalid_body", 400)
                result = await asyncio.to_thread(self.following_ops["import"], current, body["handles"])
            else:
                handle = body.get("handle")
                platform = normalize_platform(body.get("platform", DEFAULT_PLATFORM))
                chain = normalize_chain(body.get("chain", DEFAULT_CHAIN))
                uid = body.get("twitter_user_id")
                result = await asyncio.to_thread(
                    self.following_ops["follow"], current, handle, platform, chain, uid,
                )
                remark = body.get("remark")
                if isinstance(remark, str) and remark.strip():
                    color = body.get("color", DEFAULT_COLOR)
                    result["remark_result"] = await asyncio.to_thread(
                        self.following_ops["set_remark"], current, result["handle"], remark, platform, color,
                    )
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def unfollow(self, handle, *, platform=DEFAULT_PLATFORM, chain=DEFAULT_CHAIN, twitter_user_id=None):
        async with self.following_lock:
            current = self._require_credentials()
            result = await asyncio.to_thread(
                self.following_ops["unfollow"], current, handle, platform, chain, twitter_user_id,
            )
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def update_remark(self, handle, body):
        if not isinstance(body, dict):
            raise FollowingError("invalid_body", 400)
        remark = body.get("remark")
        platform = normalize_platform(body.get("platform", DEFAULT_PLATFORM))
        color = body.get("color", DEFAULT_COLOR)
        async with self.following_lock:
            current = self._require_credentials()
            result = await asyncio.to_thread(
                self.following_ops["set_remark"], current, handle, remark, platform, color,
            )
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def remove_remark(self, handle, *, platform=DEFAULT_PLATFORM):
        async with self.following_lock:
            current = self._require_credentials()
            result = await asyncio.to_thread(
                self.following_ops["delete_remark"], current, handle, platform,
            )
            self._invalidate_following_cache()
            return redact_record(result, current.secrets)

    async def export_following(self):
        current = self._require_credentials()
        data = await asyncio.to_thread(self.following_ops["export"], current)
        return redact_record(data, current.secrets)

    async def restore_following(self, backup, *, chain=DEFAULT_CHAIN, dry_run=False):
        async with self.following_lock:
            current = self._require_credentials()
            result = await asyncio.to_thread(
                self.following_ops["restore"], current, backup, chain, dry_run,
            )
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
        self.thread = Thread(target=self.run, name="gmgn-upstream", daemon=True)
        self.totals = dict(heartbeats=0, connections=0, errors=0, renewals=0)

    def update(self, credentials, connected, heartbeats, stats):
        values = dict(heartbeats=heartbeats, connections=stats["connections"],
                      errors=stats["errors"], renewals=stats["renewals"])
        combined = {key: self.totals[key] + value for key, value in values.items()}

        def apply():
            if self.bus.credentials is not None and self.bus.credentials.device_id != credentials.device_id:
                self.bus.following_cache = None
                self.bus.following_at = 0.0
            self.bus.credentials = credentials
            self.bus.status = dict(ws_connected=connected,
                                   reconnects=max(0, combined["connections"] - 1), **combined)
        self.loop.call_soon_threadsafe(apply)

    def problem(self, reason):
        def apply():
            self.bus.credentials_error = reason
        self.loop.call_soon_threadsafe(apply)

    def publish(self, frame, credentials):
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
                future = asyncio.run_coroutine_threadsafe(deliver(event), self.loop)
                future.result(timeout=5)

    RETRY = 5

    def run(self):
        last = None
        while not self.stop.is_set():
            try:
                credentials = load_credentials()
                last = None
                self.problem(None)
                if self.translation_lang != DEFAULT_TRANSLATION_LANG:
                    listen(credentials, self.channels, float("inf"), 300, False,
                           observer=self, stop=self.stop, translation_lang=self.translation_lang)
                else:
                    listen(credentials, self.channels, float("inf"), 300, False,
                           observer=self, stop=self.stop)
            except Exception as exc:
                # Waiting for an import retries every few seconds; log each new reason once.
                reason = error_label(exc)
                if reason != last:
                    log("upstream_error", reason=reason)
                    last = reason
                if isinstance(exc, RequestError):
                    self.problem(reason)
                self.totals["errors"] += 1
                self.loop.call_soon_threadsafe(self.failed)
                self.stop.wait(self.RETRY)

    def failed(self):
        for key in self.totals:
            self.totals[key] = max(self.totals[key], self.bus.status[key] + int(key == "errors"))
        self.bus.status.update(self.totals, ws_connected=False)


def number(query, key, default=None):
    value = query.get(key)
    if value is None:
        return default
    if not value.isascii() or not value.isdecimal() or len(value) > 16:
        raise web.HTTPBadRequest(text=f"Invalid {key}")
    return int(value)


def gap_response(bus):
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


def make_app(bus=None, channels=None, translation_lang=DEFAULT_TRANSLATION_LANG):
    app = web.Application(middlewares=[loopback_requests])
    app[BUS] = bus if bus is not None else Bus()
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
        app[BUS].closing = True
        app[BUS].wake()

    app.on_shutdown.append(shutdown)
    if channels is not None:
        async def upstream_context(app):
            upstream = Upstream(app[BUS], channels, translation_lang=translation_lang)
            upstream.thread.start()
            yield
            upstream.stop.set()
            await asyncio.to_thread(upstream.thread.join, 25)

        app.cleanup_ctx.append(upstream_context)
    return app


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
    try:
        port = int(os.getenv("GMGN_BUS_PORT", PORT))
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise SystemExit("Invalid GMGN_BUS_PORT")
    store = CredentialFile()
    store.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with store.lock():
        web.run_app(
            make_app(
                Bus(translation_scope=translation_scope),
                channels=PERSONAL + public,
                translation_lang=translation_lang,
            ),
            host=HOST, port=port, access_log=None, handler_cancellation=True, print=None,
        )


if __name__ == "__main__":
    main()
