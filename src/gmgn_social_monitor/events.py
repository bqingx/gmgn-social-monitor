"""Normalize upstream records and retain a bounded replay window."""
import base64
from collections import OrderedDict
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import tempfile
import time
import zlib
from urllib.parse import quote

TWEET_TYPES = {"tweet", "reply", "quote", "repost"}
DELETED_ACTIONS = {"delete_post", "deleted_tweet", "deleted_repost", "deleted_reply", "deleted_quote"}
ACTION_ALIASES = {"retweet": "repost"}
REFERENCE_TYPES = {"repost": "retweeted", "reply": "replied_to", "quote": "quoted",
                   "delete_post": "deleted", "deleted_tweet": "deleted", "deleted_repost": "deleted",
                   "deleted_reply": "deleted", "deleted_quote": "deleted"}
VERIFIED_TYPES = {"blue", "business", "government"}
TRANSLATION_CHANNEL = "twitter_monitor_translation"
TRANSLATION_SCOPES = ("matched", "personal", "all")
DEFAULT_TRANSLATION_SCOPE = "matched"
PERSONAL_CHANNELS = frozenset({"twitter_user_monitor_basic", "twitter_user_monitor_token"})
TRANSLATION_KEYS = (
    ("c", "content"),
    ("sc", "source_content"),
    ("qc", "quoted_content"),
    ("sqc", "source_quoted_content"),
    ("d", "description"),
    ("fd", "follow_description"),
    ("atl", "article_title"),
    ("at", "article_text"),
    ("satl", "source_article_title"),
    ("sat", "source_article_text"),
    ("qatl", "quoted_article_title"),
    ("qat", "quoted_article_text"),
    ("sqatl", "source_quoted_article_title"),
    ("sqat", "source_quoted_article_text"),
)
BANNER_BEFORE = ("bb", "before_banner", "old_banner")
BANNER_AFTER = ("ab", "b", "banner", "after_banner")
PROFILE_ACTIONS = {"profile", "photo", "description", "banner", "name", "nickname", "handle",
                   "pin", "unpin", "pin_post", "unpin_post"}
PLATFORM_NAMES = {
    0: "twitter",
    1: "truth_social",
    2: "binance_square",
    3: "exchange_listing",
    4: "instagram",
}
PLATFORM_ALIASES = {
    "twitter": 0, "x": 0,
    "truthsocial": 1, "truth_social": 1, "truth": 1,
    "binancesquare": 2, "binance_square": 2, "binance": 2, "square": 2,
    "exchangelisting": 3, "exchange_listing": 3, "listing": 3,
    "instagram": 4, "ig": 4, "ins": 4,
}
SECRET_KEYS = {"accesstoken", "refreshtoken", "tradetoken", "authorization", "cookie",
               "setcookie", "password", "apikey", "privatekey", "deviceid", "fpdid", "dpopjwk"}
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def platform_name(platform_id):
    return PLATFORM_NAMES.get(platform_id, f"platform_{platform_id}")


def parse_platform(value, *, default=0):
    if value is None or value == "":
        return default
    if type(value) is bool:
        raise ValueError("invalid_platform")
    if isinstance(value, str):
        text = value.strip().lower()
        if text.isascii() and text.isdecimal():
            value = int(text)
        else:
            key = text.replace("-", "_")
            if key in PLATFORM_ALIASES:
                return PLATFORM_ALIASES[key]
            compact = key.replace("_", "")
            if compact in PLATFORM_ALIASES:
                return PLATFORM_ALIASES[compact]
            raise ValueError("invalid_platform")
    if type(value) is not int or not 0 <= value <= 20:
        raise ValueError("invalid_platform")
    return value


def post_url(platform_id, handle, tweet_id, explicit_url=None, author_url=None):
    if platform_id == 1:  # Truth Social
        if handle and tweet_id:
            return f"https://truthsocial.com/@{quote(handle, safe='')}/posts/{quote(tweet_id, safe='')}"
        if explicit_url:
            return explicit_url
        if handle:
            return f"https://truthsocial.com/@{quote(handle, safe='')}"
        return None
    if platform_id == 2:  # Binance Square
        if tweet_id:
            return f"https://www.binance.com/en-US/square/post/{quote(tweet_id, safe='')}"
        if explicit_url:
            return explicit_url
        if handle:
            return f"https://www.binance.com/en-US/square/profile/{quote(handle, safe='')}"
        return None
    if platform_id == 3:  # Exchange Listing
        return explicit_url or author_url
    if platform_id == 4:  # Instagram
        if handle and tweet_id:
            if tweet_id.isascii() and tweet_id.isdigit():
                return f"https://www.instagram.com/stories/{quote(handle, safe='')}/{quote(tweet_id, safe='')}"
            return f"https://www.instagram.com/p/{quote(tweet_id, safe='')}"
        if explicit_url:
            return explicit_url
        if handle:
            return f"https://www.instagram.com/{quote(handle, safe='')}"
        return None
    # Default: Twitter / X
    if handle and tweet_id:
        return f"https://x.com/{quote(handle, safe='')}/status/{quote(tweet_id, safe='')}"
    if tweet_id and tweet_id.isascii() and tweet_id.isdigit() and not explicit_url:
        return f"https://x.com/i/web/status/{tweet_id}"
    return explicit_url


def redact_record(value, secrets):
    if isinstance(value, dict):
        return {redact_record(key, secrets): redact_record(item, secrets) for key, item in value.items()
                if re.sub(r"[^a-z]", "", key.lower()) not in SECRET_KEYS}
    if isinstance(value, list):
        return [redact_record(item, secrets) for item in value]
    if isinstance(value, str):
        for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
            value = value.replace(secret, "[REDACTED]")
        return JWT.sub("[REDACTED]", value)
    return None if isinstance(value, float) and not math.isfinite(value) else value


def pick(source, *keys):
    for key in keys:
        value = source.get(key)
        if value is not None and value != "":
            return value
    return None


def object_value(value):
    return value if isinstance(value, dict) else {}


def string(value):
    return value if isinstance(value, str) else None


def identifier(value):
    return str(value) if type(value) in (str, int) else None


def iso(value):
    try:
        if isinstance(value, str) and not value.replace(".", "", 1).isdigit():
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return None
        else:
            seconds = float(value)
            if seconds >= 100_000_000_000:
                seconds /= 1000
            dt = datetime.fromtimestamp(seconds, timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def array(value):
    if isinstance(value, list):
        return value
    return [] if value is None else [value]


def media(value):
    if not isinstance(value, list):
        return []
    return [{"type": pick(item, "t", "type"), "url": pick(item, "u", "url")}
            for item in value if isinstance(item, dict)]


def follower_count(value):
    try:
        return int(value) if type(value) in (int, str) else None
    except ValueError:
        return None


def profile_value(profile, keys):
    return next((profile[key] for key in keys if profile.get(key) is not None), None)


def verified_type(value):
    return value if isinstance(value, str) and value in VERIFIED_TYPES else None


def article_value(container):
    if not isinstance(container, dict):
        return None
    title = string(container.get("atl"))
    text = string(container.get("at"))
    thumbnail = string(container.get("atb"))
    if not (title or text or thumbnail):
        return None
    return {"title": title, "thumbnail": thumbnail, "text": text}


def build_reference(raw, id_key, user_key, content_key, ref_type):
    if not any(key in raw for key in (id_key, user_key, content_key)):
        return None
    source_user = object_value(raw.get(user_key))
    source_content = object_value(raw.get(content_key))
    ref = {
        "tweet_id": identifier(raw.get(id_key)),
        "author_handle": source_user.get("s"),
        "author_name": source_user.get("n"),
        "author_avatar": source_user.get("a"),
        "author_followers": follower_count(source_user.get("f")),
        "text": source_content.get("t"),
        "media": media(source_content.get("m")),
        "type": ref_type,
    }
    uid = identifier(source_user.get("uid"))
    if uid is not None:
        ref["author_user_id"] = uid
    vt = verified_type(source_user.get("vt"))
    if vt is not None:
        ref["author_verified_type"] = vt
    art = article_value(source_content)
    if art is not None:
        ref["article"] = art
    return ref


def normalize(channel, item, received_at, secrets=()):
    raw = redact_record(item, secrets)
    if channel == TRANSLATION_CHANNEL:
        lang = string(raw.get("l"))
        translated = {
            dest: raw[src]
            for src, dest in TRANSLATION_KEYS
            if isinstance(raw.get(src), str) and raw[src] != ""
        }
        internal_id = identifier(pick(raw, "ei", "i", "internal_id"))
        text = translated.get("content") or translated.get("article_text") or translated.get("description")
        identity = json.dumps([channel, raw], sort_keys=True, separators=(",", ":")).encode()
        return {
            "event_id": sha256(identity).hexdigest(), "channel": channel,
            "platform": 0, "platform_name": platform_name(0),
            "event_type": "translation", "action": "translation",
            "complete": True,
            "original_action": None, "internal_id": internal_id,
            "author_handle": None, "author_name": None, "followers": None,
            "text": text, "lang": lang, "translation": translated,
            "author": {"handle": None, "name": None, "avatar": None, "followers": None, "tags": []},
            "content": {"text": text, "media": []}, "article": None,
            "reference": None, "quoted_reference": None, "target_user": None,
            "avatar_change": None, "bio_change": None, "banner_change": None,
            "name_change": None, "handle_change": None,
            "tweet_id": None, "tweet_url": None, "timestamp": 0,
            "tokens": [], "cas": [], "token_type": None,
            "created_at": None, "received_at": iso(received_at), "raw": raw,
        }

    user = object_value(pick(raw, "u", "author", "user"))
    main = object_value(pick(raw, "c", "content"))
    profile = object_value(raw.get("p") if isinstance(raw.get("p"), dict) else raw.get("profile"))
    action = string(pick(raw, "tw", "tw_type", "action", "event_type", "type"))
    action = ACTION_ALIASES.get(action, action)
    if action == "other" and profile.keys() & set(BANNER_BEFORE + BANNER_AFTER):
        action = "banner"
    if action is None:
        action = "token" if channel.endswith("_token") else "unknown"

    author = {
        "handle": string(pick(user, "s", "handle", "screen_name", "username")
                         or pick(raw, "author_handle", "screen_name")),
        "name": string(pick(user, "n", "name", "display_name") or raw.get("author_name")),
        "avatar": pick(user, "a", "avatar"),
        "followers": follower_count(pick(user, "f", "followers_count", "followers")),
        "tags": array(pick(raw, "ut", "user_tags")),
    }
    author_uid = identifier(pick(user, "uid", "twitter_user_id", "user_id"))
    if author_uid is not None:
        author["user_id"] = author_uid
    author_vt = verified_type(pick(user, "vt", "verified_type"))
    if author_vt is not None:
        author["verified_type"] = author_vt
    handle = (author["handle"] or "").strip().lstrip("@")
    article = article_value(main)
    if article is None and isinstance(raw.get("article"), dict):
        raw_art = raw["article"]
        art_body = raw_art.get("body") if isinstance(raw_art.get("body"), dict) else {}
        art_title = string(raw_art.get("title"))
        art_text = string(art_body.get("text") if art_body else raw_art.get("text"))
        art_thumb = string(raw_art.get("thumbnail"))
        if art_title or art_text or art_thumb:
            article = {"title": art_title, "thumbnail": art_thumb, "text": art_text}
    content_text = main.get("t", main.get("text", raw.get("text")))
    if content_text is None and article is not None:
        content_text = article["text"] or article["title"]
    content = {"text": content_text, "media": media(pick(main, "m", "media"))}
    tweet_id = identifier(pick(raw, "ti", "tweet_id", "tweetId", "tid"))
    if tweet_id is None and action in TWEET_TYPES:
        tweet_id = identifier(pick(raw, "id") or pick(main, "tweet_id", "id"))
    raw_platform = pick(raw, "pf", "platform")
    try:
        platform_id = parse_platform(raw_platform, default=0)
    except ValueError:
        platform_id = 0
    internal_id = identifier(pick(raw, "i", "internal_id", "id"))
    explicit_url = string(pick(raw, "tweet_url", "tweetUrl"))
    author_url = string(user.get("url"))
    tweet_url = post_url(platform_id, handle, tweet_id, explicit_url=explicit_url, author_url=author_url)

    reference_keys = ("si", "su", "sc")
    used_q_as_primary = False
    if action == "quote" and not any(key in raw for key in reference_keys):
        reference_keys = ("qi", "qu", "qc")
        used_q_as_primary = True
    reference = build_reference(
        raw, *reference_keys, REFERENCE_TYPES.get(action, "referenced"),
    )
    quoted_reference = build_reference(raw, "sqi", "squ", "sqc", "quoted")
    if quoted_reference is None and not used_q_as_primary:
        quoted_reference = build_reference(raw, "qi", "qu", "qc", "quoted")

    target_user = None
    target = object_value(object_value(raw.get("f")).get("f"))
    if action in {"follow", "unfollow"} and target:
        target_user = {name: target.get(key) for name, key in
                       zip(("handle", "name", "bio", "avatar", "banner"), "sndab", strict=True)}
        target_user["followers"] = follower_count(target.get("f"))
        target_uid = identifier(target.get("uid"))
        if target_uid is not None:
            target_user["user_id"] = target_uid
        target_vt = verified_type(target.get("vt"))
        if target_vt is not None:
            target_user["verified_type"] = target_vt
        target_fi = follower_count(target.get("fi"))
        if target_fi is not None:
            target_user["following"] = target_fi
    avatar_change = ({"before": profile.get("ba"), "after": profile.get("aa")}
                     if action == "photo" and profile else None)
    bio_change = ({"before": profile.get("bd"), "after": profile.get("d")}
                  if action == "description" and profile else None)
    banner_change = ({"before": profile_value(profile, BANNER_BEFORE),
                      "after": profile_value(profile, BANNER_AFTER)}
                     if action == "banner" and profile else None)
    name_change = ({"before": profile.get("bn"), "after": profile.get("an")}
                   if profile.keys() & {"bn", "an"} else None)
    handle_change = ({"before": profile.get("bh"), "after": profile.get("ah")}
                     if profile.keys() & {"bh", "ah"} else None)

    raw_timestamp = pick(raw, "ts", "tw_timestamp", "created_at", "createdAt", "timestamp")
    created = iso(raw_timestamp)
    try:
        timestamp = int(raw_timestamp)
        if timestamp > 9_999_999_999:
            timestamp //= 1000
    except (TypeError, ValueError, OverflowError):
        timestamp = int(datetime.fromisoformat(created).timestamp()) if created else 0
    tokens = array(pick(raw, "tokens", "token") or pick(main, "tokens", "token"))
    cas = array(pick(raw, "cas", "ca", "contract_addresses") or pick(main, "cas", "ca"))
    if channel.endswith("_token"):
        event_type = "token"
        compact = object_value(raw.get("t"))
        if compact:
            token_keys = {"chain": "c", "symbol": "s", "ca": "a", "icon": "i",
                          "price": "p", "price_24h": "p1", "mcap": "mc"}
            tokens = [*tokens, {key: compact[value] for key, value in token_keys.items()
                               if value in compact}]
            if compact.get("a") is not None and compact["a"] not in cas:
                cas = [*cas, compact["a"]]
    elif action in PROFILE_ACTIONS:
        event_type = "profile"
    elif action in DELETED_ACTIONS:
        event_type = "delete"
    else:
        event_type = {"repost": "retweet", "unfollow": "follow"}.get(action, action)
        if event_type not in {"tweet", "reply", "quote", "retweet", "follow", "token"}:
            event_type = "unknown"

    # Dedupe identical records per channel, preserving later enriched versions.
    complete = bool(pick(raw, "cp", "complete"))
    lang = string(pick(raw, "l", "lang"))
    inline_translation = raw.get("translation") if isinstance(raw.get("translation"), dict) else None
    identity = json.dumps([channel, raw], sort_keys=True, separators=(",", ":")).encode()
    event = {
        "event_id": sha256(identity).hexdigest(), "channel": channel,
        "platform": platform_id, "platform_name": platform_name(platform_id),
        "event_type": event_type,
        "action": action, "complete": complete, "lang": lang,
        "original_action": pick(raw, "stw", "sub_tw_type"), "internal_id": internal_id,
        "author_handle": handle.lower() or None, "author_name": author["name"],
        "followers": author["followers"], "text": content["text"],
        "author": author, "content": content, "article": article,
        "reference": reference, "quoted_reference": quoted_reference, "target_user": target_user,
        "avatar_change": avatar_change, "bio_change": bio_change, "banner_change": banner_change,
        "name_change": name_change, "handle_change": handle_change,
        "tweet_id": tweet_id, "tweet_url": tweet_url, "timestamp": timestamp,
        "tokens": tokens, "cas": cas, "token_type": raw.get("tt"),
        "created_at": created, "received_at": iso(received_at), "raw": raw,
    }
    if inline_translation is not None:
        event["translation"] = inline_translation
    return event


@dataclass(frozen=True, slots=True)
class Filters:
    handles: frozenset = frozenset()
    types: frozenset = frozenset()
    channels: frozenset = frozenset()
    platforms: frozenset = frozenset()
    complete_only: bool = False

    @classmethod
    def from_query(cls, query):
        def names(key):
            return frozenset((part.strip().lower().lstrip("@") if key == "handles" else part.strip().lower())
                             for part in query.get(key, "").split(",") if part.strip())

        raw_platforms = names("platforms")
        parsed_platforms = []
        for token in raw_platforms:
            try:
                parsed_platforms.append(parse_platform(token))
            except ValueError:
                parsed_platforms.append(-1)
        complete_only = query.get("complete") == "1"
        return cls(names("handles"), frozenset(ACTION_ALIASES.get(key, key) for key in names("types")),
                   names("channels"), frozenset(parsed_platforms), complete_only)

    def matches(self, item):
        return ((not self.handles or item.handle in self.handles)
                and (not self.types or item.action in self.types)
                and (not self.channels or item.channel in self.channels)
                and (not self.platforms or item.platform in self.platforms)
                and (not self.complete_only or item.complete))


@dataclass(frozen=True, slots=True)
class Record:
    seq: int
    event_id: str
    handle: str | None
    action: str
    channel: str
    compressed: bytes
    platform: int = 0
    complete: bool = False

    def json(self):
        return zlib.decompress(self.compressed)


class ReplayGap(Exception):
    pass


class EventBuffer:
    def __init__(self, capacity=2000, baseline=None):
        self.capacity = capacity
        self.seq = time.time_ns() // 1000 if baseline is None else baseline
        self.floor = self.seq
        self.records = OrderedDict()
        self.ids = set()

    def add(self, event):
        if event["event_id"] in self.ids:
            return None
        seq = self.seq + 1
        wire = json.dumps({"seq": seq, **event}, ensure_ascii=True, separators=(",", ":")).encode()
        item = Record(seq, event["event_id"], event["author_handle"], event["action"],
                      event["channel"], zlib.compress(wire, 1), event.get("platform", 0),
                      bool(event.get("complete")))
        if len(self.records) == self.capacity:
            _, removed = self.records.popitem(last=False)
            self.ids.remove(removed.event_id)
            self.floor = removed.seq
        self.seq = seq
        self.records[seq] = item
        self.ids.add(item.event_id)
        return item

    def bounds(self):
        return {"oldest_seq": next(iter(self.records), None), "latest_seq": self.seq}

    def after(self, cursor, filters, limit=None):
        if cursor and cursor < self.floor:
            raise ReplayGap
        if cursor > self.seq:
            raise ReplayGap
        result = []
        for seq in range(max(cursor, self.floor) + 1, self.seq + 1):
            item = self.records[seq]
            if filters.matches(item):
                result.append(item)
                if limit is not None and len(result) == limit:
                    break
        return result

    def recent(self, filters, limit):
        result = []
        for item in reversed(self.records.values()):
            if filters.matches(item):
                result.append(item)
                if len(result) == limit:
                    break
        return list(reversed(result))

    def save_snapshot(self, path):
        target = Path(path)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = {
            "version": 1,
            "seq": self.seq,
            "floor": self.floor,
            "records": [
                {
                    "seq": item.seq,
                    "event_id": item.event_id,
                    "handle": item.handle,
                    "action": item.action,
                    "channel": item.channel,
                    "platform": item.platform,
                    "complete": item.complete,
                    "compressed": base64.b64encode(item.compressed).decode("ascii"),
                }
                for item in self.records.values()
            ],
        }
        fd, temp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
        except BaseException:
            with suppress(OSError):
                os.unlink(temp)
            raise

    def load_snapshot(self, path):
        target = Path(path)
        if not target.exists():
            return False
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            return False
        if not isinstance(raw, dict) or raw.get("version") != 1:
            return False
        seq = raw.get("seq")
        floor = raw.get("floor")
        entries = raw.get("records")
        if type(seq) is not int or type(floor) is not int or not isinstance(entries, list):
            return False
        if seq < 0 or floor < 0 or floor > seq:
            return False
        if len(entries) > self.capacity:
            entries = entries[-self.capacity:]
            if entries and type(entries[0].get("seq")) is int:
                floor = entries[0]["seq"] - 1
        loaded = OrderedDict()
        loaded_ids = set()
        expected = floor + 1
        for entry in entries:
            if not isinstance(entry, dict):
                return False
            item_seq = entry.get("seq")
            event_id = entry.get("event_id")
            action = entry.get("action")
            channel = entry.get("channel")
            handle = entry.get("handle")
            platform = entry.get("platform", 0)
            complete = entry.get("complete", False)
            comp_b64 = entry.get("compressed")
            if (
                type(item_seq) is not int
                or item_seq != expected
                or not isinstance(event_id, str)
                or not event_id
                or event_id in loaded_ids
                or not isinstance(action, str)
                or not isinstance(channel, str)
                or (handle is not None and not isinstance(handle, str))
                or type(platform) is not int
                or not isinstance(complete, bool)
                or not isinstance(comp_b64, str)
            ):
                return False
            try:
                compressed = base64.b64decode(comp_b64.encode("ascii"), validate=True)
                zlib.decompress(compressed)
            except (ValueError, zlib.error):
                return False
            loaded[item_seq] = Record(
                item_seq, event_id, handle, action, channel, compressed, platform, complete,
            )
            loaded_ids.add(event_id)
            expected += 1
        if loaded and expected - 1 != seq:
            return False
        if not loaded and floor != seq:
            return False
        self.seq = seq
        self.floor = floor
        self.records = loaded
        self.ids = loaded_ids
        return True


def parse_translation_scope(value):
    if value is None or value == "":
        return DEFAULT_TRANSLATION_SCOPE
    if not isinstance(value, str):
        raise ValueError("invalid_translation_scope")
    normalized = value.strip().lower()
    if normalized not in TRANSLATION_SCOPES:
        raise ValueError("invalid_translation_scope")
    return normalized


def enrich_translation(event, source):
    enriched = dict(event)
    enriched["platform"] = source["platform"]
    enriched["platform_name"] = source["platform_name"]
    enriched["author_handle"] = source["author_handle"]
    enriched["author_name"] = source["author_name"]
    enriched["followers"] = source["followers"]
    if source.get("author"):
        enriched["author"] = dict(source["author"])
    enriched["tweet_id"] = source["tweet_id"]
    enriched["tweet_url"] = source["tweet_url"]
    enriched["source_channel"] = source["channel"]
    enriched["source_action"] = source["action"]
    if source.get("seq") is not None:
        enriched["source_seq"] = source["seq"]
    return enriched


class TranslationCorrelator:
    """Correlate async translation frames with recent source events by internal_id."""

    def __init__(self, scope=DEFAULT_TRANSLATION_SCOPE, *, max_sources=4096,
                 max_pending=512, pending_ttl=30.0, clock=time.monotonic):
        self.scope = parse_translation_scope(scope)
        self.max_sources = max_sources
        self.max_pending = max_pending
        self.pending_ttl = pending_ttl
        self.clock = clock
        self.sources = OrderedDict()
        self.pending = OrderedDict()
        self.matched = 0
        self.dropped = 0

    def prune(self, now=None):
        now = self.clock() if now is None else now
        while self.pending:
            iid, (expires_at, events) = next(iter(self.pending.items()))
            if expires_at > now:
                break
            self.pending.popitem(last=False)
            self.dropped += len(events)

    def _eligible_source(self, event):
        channel = event.get("channel")
        if channel == TRANSLATION_CHANNEL or event.get("event_type") == "translation":
            return False
        if not event.get("internal_id"):
            return False
        if self.scope == "personal" and channel not in PERSONAL_CHANNELS:
            return False
        return True

    @staticmethod
    def _channel_priority(channel):
        if channel in PERSONAL_CHANNELS:
            return 3 if channel.endswith("_basic") else 2
        return 1 if isinstance(channel, str) and channel.endswith("_basic") else 0

    @staticmethod
    def _extract_meta(event, seq):
        platform_id = event.get("platform", 0)
        return {
            "channel": event["channel"],
            "action": event.get("action"),
            "platform": platform_id,
            "platform_name": event.get("platform_name", platform_name(platform_id)),
            "author_handle": event.get("author_handle"),
            "author_name": event.get("author_name"),
            "followers": event.get("followers"),
            "author": dict(event["author"]) if isinstance(event.get("author"), dict) else None,
            "tweet_id": event.get("tweet_id"),
            "tweet_url": event.get("tweet_url"),
            "seq": seq,
        }

    def _merge_meta(self, existing, incoming):
        merged = dict(existing)
        incoming_wins = self._channel_priority(incoming["channel"]) >= self._channel_priority(existing["channel"])
        if incoming_wins:
            merged["channel"] = incoming["channel"]
            if incoming.get("action"):
                merged["action"] = incoming["action"]
            if incoming.get("seq") is not None:
                merged["seq"] = incoming["seq"]
        for key in ("platform", "platform_name", "author_handle", "author_name",
                    "followers", "author", "tweet_id", "tweet_url"):
            value = incoming.get(key)
            if value is not None and (incoming_wins or merged.get(key) is None):
                merged[key] = value
        if merged.get("seq") is None and incoming.get("seq") is not None:
            merged["seq"] = incoming["seq"]
        return merged

    def record_source(self, event, seq=None):
        now = self.clock()
        self.prune(now)
        if not self._eligible_source(event):
            return []
        iid = event["internal_id"]
        incoming = self._extract_meta(event, seq)
        if iid in self.sources:
            self.sources[iid] = self._merge_meta(self.sources[iid], incoming)
            self.sources.move_to_end(iid)
        else:
            if len(self.sources) >= self.max_sources:
                self.sources.popitem(last=False)
            self.sources[iid] = incoming
        queued = self.pending.pop(iid, None)
        if not queued:
            return []
        expires_at, events = queued
        if expires_at <= now:
            self.dropped += len(events)
            return []
        meta = self.sources[iid]
        self.matched += len(events)
        return [enrich_translation(item, meta) for item in events]

    def handle_translation(self, event):
        now = self.clock()
        self.prune(now)
        iid = event.get("internal_id")
        if iid and iid in self.sources:
            self.sources.move_to_end(iid)
            self.matched += 1
            return enrich_translation(event, self.sources[iid])
        if self.scope == "all":
            return event
        if not iid:
            self.dropped += 1
            return None
        expires_at = now + self.pending_ttl
        if iid in self.pending:
            _, existing_events = self.pending.pop(iid)
            if len(existing_events) >= 4:
                self.dropped += 1
                existing_events = existing_events[1:]
            existing_events.append(event)
            self.pending[iid] = (expires_at, existing_events)
        else:
            if len(self.pending) >= self.max_pending:
                _, (_, evicted) = self.pending.popitem(last=False)
                self.dropped += len(evicted)
            self.pending[iid] = (expires_at, [event])
        return None
