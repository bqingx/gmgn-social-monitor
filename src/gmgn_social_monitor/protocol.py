"""Small GMGN wire-format parser based on the observed upstream field names."""
import json
from datetime import datetime
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

CHANNEL = "twitter_user_monitor_basic"
TAIPEI = ZoneInfo("Asia/Taipei")


def gmgn_url(url, scheme):
    parts = urlsplit(url)
    host = parts.hostname or ""
    return (
        parts.scheme == scheme
        and (host == "gmgn.ai" or host.endswith(".gmgn.ai"))
        and parts.username is None
        and parts.password is None
        and parts.port in (443, None)
    )


def websocket_url(url):
    parts = urlsplit(url)
    return gmgn_url(url, "wss") and (
        "/ws" in parts.path or "socket.io" in parts.path or "transport=websocket" in parts.query
    )


def payload(frame):
    if not isinstance(frame, str):
        return {}
    try:
        value = json.loads(frame.lstrip("0123456789"))
        if isinstance(value, list) and len(value) >= 2:
            value = value[1]
        if isinstance(value, str):
            value = json.loads(value)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def is_heartbeat(frame):
    data = payload(frame)
    return data.get("action") == "heartbeat" or data.get("channel") == "heartbeat"


def is_subscription(frame):
    data = payload(frame)
    return data.get("action") == "subscribe" and data.get("channel") == CHANNEL


def redact(value, secrets):
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        value = value.replace(secret, "[REDACTED]")
    return value


def tweet_summaries(frame, received_at, secrets=()):
    data = payload(frame)
    if data.get("channel") != CHANNEL or not isinstance(data.get("data"), list):
        return
    for item in data["data"]:
        if not isinstance(item, dict):
            continue
        author = item.get("u")
        handle = author.get("s") if isinstance(author, dict) else None
        if not isinstance(handle, str) or not handle:
            continue
        content = item.get("c")
        body = content.get("t") if isinstance(content, dict) else None
        try:
            ts = int(item.get("ts"))
            if ts > 9_999_999_999:
                ts /= 1000
            timestamp = datetime.fromtimestamp(ts, TAIPEI).isoformat(timespec="milliseconds") if ts > 0 else None
            delay = round((received_at - ts) * 1000) if ts > 0 else None
        except (ValueError, TypeError, OverflowError, OSError):
            timestamp, delay = None, None
        yield {
            "handle": redact(handle, secrets),
            "action": redact(str(item.get("tw") or "unknown"), secrets),
            "text": redact(body, secrets)[:80] if isinstance(body, str) else "",
            "timestamp": timestamp,
            "delay_ms": delay,
        }
