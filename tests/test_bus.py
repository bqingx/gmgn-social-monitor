import asyncio
from dataclasses import replace
import json
import time

from aiohttp.test_utils import TestClient, TestServer
import pytest

from gmgn_social_monitor.bus import Bus, make_app
from gmgn_social_monitor.events import EventBuffer, Filters, ReplayGap, normalize
from gmgn_social_monitor.listener import PERSONAL
from test_listener import credential_set

CHANNEL = PERSONAL[0]


def sample(**extra):
    return {
        "tw": "tweet", "ti": "12345", "i": "event-1", "ts": 1796047654321,
        "u": {"s": "@Alice", "n": "Alice", "a": "avatar", "f": 42}, "ut": ["tag"],
        "c": {"t": "hello", "m": [{"t": "image", "u": "https://example.invalid/media"}]},
        "tokens": [{"symbol": "SAMPLE"}], "cas": ["contract"],
        **extra,
    }


def test_tweet_short_keys_and_raw_redaction():
    raw = sample(access_token="private-access", nested={"refreshToken": "private-refresh",
                 "detail": "prefix private-access", "private-refresh": "key secret"})
    event = normalize(CHANNEL, raw, 1796047655, ("private-access", "private-refresh"))
    assert event["action"] == event["event_type"] == "tweet"
    assert event["timestamp"] == 1796047654
    assert event["created_at"].endswith(".321Z")
    assert event["received_at"].endswith(".000Z")
    assert event["author_handle"] == "alice"
    assert event["author"] == {"handle": "@Alice", "name": "Alice", "avatar": "avatar",
                               "followers": 42, "tags": ["tag"]}
    assert event["content"] == {"text": "hello", "media": [
        {"type": "image", "url": "https://example.invalid/media"},
    ]}
    assert event["tweet_id"] == "12345"
    assert event["internal_id"] == "event-1"
    assert event["tweet_url"] == "https://x.com/Alice/status/12345"
    assert event["tokens"] == [{"symbol": "SAMPLE"}]
    assert event["cas"] == ["contract"]
    assert "private-" not in json.dumps(event)
    assert event["raw"]["nested"]["detail"] == "prefix [REDACTED]"


@pytest.mark.parametrize(("action", "ref_type"), [
    ("repost", "retweeted"), ("retweet", "retweeted"), ("reply", "replied_to"),
    ("quote", "quoted"), ("delete_post", "deleted"),
])
def test_reference_actions(action, ref_type):
    event = normalize(CHANNEL, sample(tw=action, stw="reply" if action == "delete_post" else None,
                      si="reference-id", su={"s": "Origin", "n": "Author", "a": "avatar", "f": "9"},
                      sc={"t": "original", "m": [{"t": "video", "u": "video-url"}]}), 1)
    assert event["action"] == ("repost" if action == "retweet" else action)
    assert event["reference"] == {
        "tweet_id": "reference-id", "type": ref_type, "author_handle": "Origin",
        "author_name": "Author", "author_avatar": "avatar", "author_followers": 9,
        "text": "original", "media": [{"type": "video", "url": "video-url"}],
    }
    assert event["original_action"] == ("reply" if action == "delete_post" else None)


@pytest.mark.parametrize("action", ["follow", "unfollow", "tweet"])
def test_follow_target(action):
    event = normalize(CHANNEL, sample(tw=action, f={"f": {
        "s": "Target", "n": "Name", "d": "bio", "a": "avatar", "b": "banner", "f": 21,
    }}), 1)
    assert event["target_user"] == (None if action == "tweet" else {
        "handle": "Target", "name": "Name", "bio": "bio", "avatar": "avatar",
        "banner": "banner", "followers": 21,
    })


@pytest.mark.parametrize(("action", "profile", "key", "before", "after"), [
    ("photo", {"ba": "old", "aa": "new"}, "avatar_change", "old", "new"),
    ("description", {"bd": "old", "d": ""}, "bio_change", "old", ""),
    ("banner", {"bb": "old", "ab": "new"}, "banner_change", "old", "new"),
    ("other", {"before_banner": "old", "after_banner": "new"}, "banner_change", "old", "new"),
    ("other", {"old_banner": "old", "banner": "new"}, "banner_change", "old", "new"),
    ("other", {"b": "new"}, "banner_change", None, "new"),
])
def test_profile_change(action, profile, key, before, after):
    event = normalize(CHANNEL, sample(tw=action, p=profile), 1)
    assert event["event_type"] == "profile"
    assert event["action"] == ("banner" if action == "other" else action)
    assert event[key] == {"before": before, "after": after}


@pytest.mark.parametrize("action", ["name", "pin", "unpin", "other", "unexpected"])
def test_other_actions_preserve_raw_details(action):
    event = normalize(CHANNEL, sample(tw=action, p={"some_key": "original data"}), 1)
    assert event["action"] == action
    assert event["raw"]["p"]["some_key"] == "original data"


def test_token_event_and_malformed_nested_fields():
    event = normalize(PERSONAL[1], {"tokens": ["TOKEN"], "u": [], "c": "malformed", "ts": "bad"}, 1)
    assert event["action"] == event["event_type"] == "token"
    assert event["tokens"] == ["TOKEN"]
    assert event["timestamp"] == 0
    assert event["author_handle"] is None
    assert event["content"] == {"text": None, "media": []}


def test_compact_token_details_and_quote_fallback():
    event = normalize(PERSONAL[1], sample(
        tw="quote", qi="reference-1", qu={"s": "Origin"}, qc={"t": "quoted"},
        tt="mention", t={"c": "sol", "s": "ABC", "a": "contract", "p": 1},
    ), 1)
    assert event["event_type"] == "token"
    assert event["action"] == "quote"
    assert event["token_type"] == "mention"
    assert event["tokens"][-1] == {"chain": "sol", "symbol": "ABC", "ca": "contract", "price": 1}
    assert event["cas"] == ["contract"]
    assert event["reference"]["tweet_id"] == "reference-1"
    assert event["reference"]["text"] == "quoted"


def test_display_name_and_handle_changes():
    event = normalize(CHANNEL, sample(
        tw="name", p={"bn": "old name", "an": "new name", "bh": "old", "ah": "new"},
    ), 1)
    assert event["event_type"] == "profile"
    assert event["name_change"] == {"before": "old name", "after": "new name"}
    assert event["handle_change"] == {"before": "old", "after": "new"}


def test_ring_boundaries_dedupe_and_filters():
    buffer = EventBuffer(baseline=10)
    original = normalize(CHANNEL, sample(), 1)
    assert buffer.add(original).seq == 11
    assert buffer.add(normalize(CHANNEL, sample(), 2)) is None
    for index in range(2000):
        record = sample(i=f"event-{index + 2}", tw="repost" if index == 1999 else "tweet")
        buffer.add(normalize(CHANNEL, record, 1))
    assert len(buffer.records) == 2000
    assert buffer.bounds() == {"oldest_seq": 12, "latest_seq": 2011}
    assert buffer.after(11, Filters(), 1)[0].seq == 12
    assert buffer.recent(Filters(), 2)[0].seq == 2010
    filters = Filters.from_query({"handles": "@ALICE", "types": "retweet", "channels": CHANNEL})
    assert [entry.seq for entry in buffer.after(11, filters)] == [2011]
    with pytest.raises(ReplayGap):
        buffer.after(10, filters)


def test_http_websocket_sse_replay_and_health():
    async def run():
        calls = []

        def following(credentials):
            calls.append(credentials)
            return [{"handle": "alice", "access_token": credentials.access_token}]

        bus = Bus(EventBuffer(capacity=3, baseline=40), following)
        bus.credentials = replace(credential_set(int(time.time()) + 100), device_id="private-device")
        bus.status.update(ws_connected=True, heartbeats=12)
        bus.publish(normalize(CHANNEL, sample(), 1))
        async with TestClient(TestServer(make_app(bus))) as client:
            async with client.get("/api/health") as response:
                state = await response.json()
                assert state["ws_connected"] and state["heartbeats"] == 12
                assert state["auth_mode"] == "legacy"
                assert state["buffered_events"] == 1
                assert 0 < state["access_token_expires_in_sec"] <= 100
                assert state["refresh_token_expires_in_sec"] > 0
                serialized = json.dumps(state)
                assert all(secret not in serialized for secret in (
                    bus.credentials.access_token, bus.credentials.refresh_token, bus.credentials.device_id,
                ))
            for suffix in ("", "", "?refresh=1"):
                async with client.get("/api/following" + suffix) as response:
                    assert await response.json() == {"users": [{"handle": "alice"}], "count": 1}
            assert len(calls) == 2
            async with client.get("/api/recent?after_seq=40&handles=@ALICE&types=tweet") as response:
                assert [item["seq"] for item in (await response.json())["events"]] == [41]
            async with client.get("/events?after_seq=9999&handles=ALICE",
                                  headers={"Last-Event-ID": "40"}) as sse:
                assert await asyncio.wait_for(sse.content.readline(), 2) == b": connected\n"
                assert await sse.content.readline() == b"\n"
                assert await sse.content.readline() == b"id: 41\n"
                assert json.loads((await sse.content.readline())[6:])["seq"] == 41
                assert await sse.content.readline() == b"\n"
                async with client.ws_connect("/ws?after_seq=40&types=repost") as ws:
                    bus.publish(normalize(CHANNEL, sample(i="live-1", tw="repost"), 2))
                    assert (await ws.receive_json(timeout=2))["seq"] == 42
                    assert await asyncio.wait_for(sse.content.readline(), 2) == b"id: 42\n"
                    assert json.loads((await sse.content.readline())[6:])["action"] == "repost"
                    assert bus.subscribers == 2
            bus.publish(normalize(CHANNEL, sample(i="live-2"), 3))
            bus.publish(normalize(CHANNEL, sample(i="live-3"), 4))
            async with client.get("/events?after_seq=40") as response:
                assert response.status == 409
                assert (await response.json())["oldest_seq"] == 42
            async with client.get("/api/recent", headers={"Origin": "https://unrelated.invalid"}) as response:
                assert response.status == 403

    asyncio.run(run())


def test_health_tracks_a_bus_from_waiting_to_imported_credentials(tmp_path, monkeypatch):
    import gmgn_social_monitor.bus as gmgn_bus
    from gmgn_social_monitor.credentials import CredentialFile

    monkeypatch.setenv("GMGN_CREDENTIALS_FILE", str(tmp_path / "creds.json"))
    monkeypatch.setattr(gmgn_bus.Upstream, "RETRY", 0.1)

    def listen(credentials, channels, seconds, refresh_before, check_following, *, observer, stop):
        observer.update(credentials, True, 1, {"connections": 1, "errors": 0, "renewals": 0})
        stop.wait()

    monkeypatch.setattr(gmgn_bus, "listen", listen)

    async def run():
        async with TestClient(TestServer(make_app(Bus(), channels=PERSONAL))) as client:
            async def wait(predicate):
                for _ in range(100):
                    async with client.get("/api/health") as response:
                        state = await response.json()
                    if predicate(state):
                        return state
                    await asyncio.sleep(0.05)
                return state

            waiting = await wait(lambda state: state["credentials_error"])
            store = CredentialFile()
            with store.lock():
                pass
            store.stage(credential_set(int(time.time()) + 3600))
            running = await wait(lambda state: state["status"] == "ok")
            return waiting, running, store

    waiting, running, store = asyncio.run(run())
    assert waiting["status"] == "awaiting_credentials"
    assert waiting["auth_mode"] is None
    assert waiting["credentials_error"] == "credential_load_failed"
    assert running["status"] == "ok" and running["credentials_error"] is None
    assert running["auth_mode"] == "legacy"
    assert not store.incoming.exists() and store.load().device_id == "sample-device"


def test_bus_reports_dpop_mode_and_clears_following_cache_on_account_switch():
    from gmgn_social_monitor.bus import Upstream
    from gmgn_social_monitor.credentials import generate_dpop_jwk

    async def run():
        bus = Bus()
        upstream = Upstream(bus, PERSONAL)
        first = replace(credential_set(int(time.time()) + 300), dpop_jwk=generate_dpop_jwk(), device_id="dev-1")
        second = replace(first, device_id="dev-2")
        stats = {"connections": 1, "errors": 0, "renewals": 0}
        upstream.update(first, True, 1, stats)
        await asyncio.sleep(0)
        assert bus.health()["auth_mode"] == "dpop"
        bus.following_cache = {"users": [{"handle": "old"}], "count": 1}
        bus.following_at = time.monotonic()
        upstream.update(second, True, 2, stats)
        await asyncio.sleep(0)
        assert bus.following_cache is None and bus.following_at == 0.0

    asyncio.run(run())


@pytest.mark.parametrize(("pf", "handle", "tid", "extra", "expected_name", "expected_url"), [
    (0, "Alice", "12345", {}, "twitter", "https://x.com/Alice/status/12345"),
    (1, "realdonaldtrump", "114001", {}, "truth_social", "https://truthsocial.com/@realdonaldtrump/posts/114001"),
    (2, "cz", "998877", {}, "binance_square", "https://www.binance.com/en-US/square/post/998877"),
    (3, "binance", "77", {"u": {"s": "binance", "url": "https://www.binance.com/en/support/announcement/1"}},
     "exchange_listing", "https://www.binance.com/en/support/announcement/1"),
    (4, "binance", "3600012345", {}, "instagram", "https://www.instagram.com/stories/binance/3600012345"),
    (4, "binance", "DHxyz123", {}, "instagram", "https://www.instagram.com/p/DHxyz123"),
])
def test_multi_platform_normalization_and_platform_filtering(pf, handle, tid, extra, expected_name, expected_url):
    raw = sample(**({"pf": pf, "ti": tid, "u": {"s": handle}} | extra))
    event = normalize(CHANNEL, raw, 1)
    assert event["platform"] == pf
    assert event["platform_name"] == expected_name
    assert event["tweet_url"] == expected_url

    buf = EventBuffer(baseline=0)
    buf.add(event)
    assert len(buf.recent(Filters.from_query({"platforms": expected_name}), 10)) == 1
    assert len(buf.recent(Filters.from_query({"platforms": str(pf)}), 10)) == 1
    assert len(buf.recent(Filters.from_query({"platforms": "nonexistent"}), 10)) == 0


def test_article_nested_quote_verified_author_and_translation_channel():
    raw = sample(
        tw="repost",
        u={"s": "Alice", "n": "Alice", "uid": "1001", "vt": "blue"},
        c={"atl": "Long Essay", "atb": "https://img/cover.png", "at": "Full body"},
        si="orig-1",
        su={"s": "Bob", "uid": "2002", "vt": "business"},
        sc={"t": "original post", "atl": "Orig Title", "at": "Orig Body"},
        sqi="quoted-2",
        squ={"s": "Carol", "vt": "government"},
        sqc={"t": "quoted text"},
    )
    event = normalize(CHANNEL, raw, 100)
    assert event["author"]["user_id"] == "1001" and event["author"]["verified_type"] == "blue"
    assert event["article"] == {"title": "Long Essay", "thumbnail": "https://img/cover.png", "text": "Full body"}
    assert event["text"] == "Full body"
    assert event["reference"]["author_user_id"] == "2002"
    assert event["reference"]["author_verified_type"] == "business"
    assert event["reference"]["article"] == {"title": "Orig Title", "thumbnail": None, "text": "Orig Body"}
    assert event["quoted_reference"]["tweet_id"] == "quoted-2"
    assert event["quoted_reference"]["author_verified_type"] == "government"
    assert event["quoted_reference"]["text"] == "quoted text"

    deleted = normalize(CHANNEL, sample(tw="deleted_tweet"), 101)
    assert deleted["event_type"] == "delete" and deleted["action"] == "deleted_tweet"

    tr = normalize(
        "twitter_monitor_translation",
        {"ei": "event-1", "l": "zh-CN", "c": "你好世界", "atl": "长文标题", "at": "长文正文"},
        102,
    )
    assert tr["event_type"] == "translation" and tr["action"] == "translation"
    assert tr["internal_id"] == "event-1" and tr["lang"] == "zh-CN"
    assert tr["text"] == "你好世界"
    assert tr["translation"] == {"content": "你好世界", "article_title": "长文标题", "article_text": "长文正文"}

    bus = Bus()
    assert bus.health()["last_event_ts"] is None and bus.health()["last_event_age_sec"] is None
    bus.publish(event)
    assert isinstance(bus.health()["last_event_ts"], float)
    assert bus.health()["last_event_age_sec"] >= 0


def test_complete_flag_lang_and_follow_target_extra_fields():
    preview = normalize(CHANNEL, sample(i="same-1", c={"t": "short"}), 1)
    full = normalize(CHANNEL, sample(i="same-1", cp=1, l="zh-CN", c={"t": "full text"}), 2)
    assert preview["complete"] is False and preview["lang"] is None
    assert full["complete"] is True and full["lang"] == "zh-CN"

    buf = EventBuffer(baseline=0)
    buf.add(preview)
    buf.add(full)
    assert len(buf.recent(Filters.from_query({}), 10)) == 2
    only_complete = buf.recent(Filters.from_query({"complete": "1"}), 10)
    assert len(only_complete) == 1 and only_complete[0].seq == 2

    fol = normalize(CHANNEL, sample(tw="follow", f={"f": {
        "uid": "99", "s": "Target", "n": "Name", "d": "bio", "a": "av", "b": "bn", "f": 21, "fi": 48, "vt": "blue",
    }}), 3)
    assert fol["target_user"]["user_id"] == "99"
    assert fol["target_user"]["verified_type"] == "blue"
    assert fol["target_user"]["following"] == 48


def test_long_key_http_messages_across_platforms_normalize_cleanly():
    bs_msg = {
        "id": "401120545141730",
        "platform": 2,
        "tw_type": "tweet",
        "tweet_id": "401120545141730",
        "complete": 1,
        "tw_timestamp": "1797821022686",
        "user": {"twitter_user_id": "RF5v7JH", "screen_name": "Binance_News", "name": "Binance News"},
        "user_tags": ["binance_square"],
        "content": {"text": "Headline"},
        "translation": {"zh-CN": {"content": "标题"}},
    }
    ev = normalize(CHANNEL, bs_msg, 100)
    assert ev["platform"] == 2 and ev["platform_name"] == "binance_square"
    assert ev["event_type"] == "tweet" and ev["action"] == "tweet" and ev["complete"] is True
    assert ev["internal_id"] == "401120545141730" and ev["timestamp"] == 1797821022
    assert ev["author"]["user_id"] == "RF5v7JH" and ev["author"]["tags"] == ["binance_square"]
    assert ev["tweet_url"] == "https://www.binance.com/en-US/square/post/401120545141730"
    assert ev["translation"] == {"zh-CN": {"content": "标题"}}

    ig_story = {
        "id": "4056677595730042354", "platform": 4, "tw_type": "tweet",
        "tweet_id": "4056677595730042354", "complete": 1, "tw_timestamp": "1797813675000",
        "user": {"twitter_user_id": "72012334051", "screen_name": "whitehouse", "followers": 100},
        "user_tags": ["instagram"], "content": {"media": [{"type": "image", "url": "https://img"}]},
    }
    ev_ig = normalize(CHANNEL, ig_story, 100)
    assert ev_ig["platform_name"] == "instagram" and ev_ig["action"] == "tweet"
    assert ev_ig["tweet_url"] == "https://www.instagram.com/stories/whitehouse/4056677595730042354"


def test_translation_correlation_enriches_filters_and_drops_global_noise():
    from gmgn_social_monitor.events import TranslationCorrelator, parse_translation_scope

    assert parse_translation_scope(None) == "matched"
    assert parse_translation_scope(" PERSONAL ") == "personal"
    with pytest.raises(ValueError, match="invalid_translation_scope"):
        parse_translation_scope("invalid")

    now = [100.0]

    async def run():
        bus = Bus(EventBuffer(baseline=10), translation_scope="matched")
        bus.translations = TranslationCorrelator(scope="matched", pending_ttl=5.0, clock=lambda: now[0])

        # 1. Source event on Instagram (pf=4) arrives first, then its matching translation.
        ig_post = normalize(CHANNEL, sample(
            i="ig-evt-1", pf=4, ti="DhMdpOtFfp4",
            u={"s": "Complex", "n": "COMPLEX", "uid": "11954021", "f": 500},
            c={"t": "Breaking news"},
        ), 100)
        bus.publish(ig_post)

        # Unrelated global translation noise should NOT enter EventBuffer.
        noise = normalize("twitter_monitor_translation", {"ei": "stranger-999", "l": "zh-CN", "c": "无关推送"}, 101)
        bus.publish(noise)
        assert len(bus.buffer.records) == 1

        # Matching translation inherits Instagram platform, handle, tweet_url, source_channel & source_seq.
        ig_tr = normalize("twitter_monitor_translation", {"ei": "ig-evt-1", "l": "zh-CN", "c": "突发新闻"}, 102)
        bus.publish(ig_tr)
        assert len(bus.buffer.records) == 2

        # 2. Out-of-order race: translation arrives slightly BEFORE its source event.
        early_tr = normalize("twitter_monitor_translation", {"ei": "bs-evt-2", "l": "zh-CN", "c": "广场公告"}, 103)
        bus.publish(early_tr)
        assert len(bus.buffer.records) == 2  # held pending

        bs_post = normalize(CHANNEL, sample(
            i="bs-evt-2", pf=2, ti="401124081477526",
            u={"s": "BinanceWallet", "n": "Binance Wallet"},
            c={"t": "Square announcement"},
        ), 104)
        bus.publish(bs_post)
        assert len(bus.buffer.records) == 4  # source (13) followed immediately by enriched translation (14)

        # Advance clock past pending_ttl so the earlier unmatched global noise expires into dropped count.
        now[0] = 110.0

        async with TestClient(TestServer(make_app(bus))) as client:
            async with client.get("/api/recent?platforms=instagram&handles=complex") as resp:
                events = (await resp.json())["events"]
                assert [e["action"] for e in events] == ["tweet", "translation"]
                tr_ev = events[1]
                assert tr_ev["platform"] == 4 and tr_ev["platform_name"] == "instagram"
                assert tr_ev["author_handle"] == "complex" and tr_ev["author_name"] == "COMPLEX"
                assert tr_ev["tweet_id"] == "DhMdpOtFfp4"
                assert tr_ev["tweet_url"] == "https://www.instagram.com/p/DhMdpOtFfp4"
                assert tr_ev["source_channel"] == CHANNEL and tr_ev["source_action"] == "tweet"
                assert tr_ev["source_seq"] == 11

            async with client.get("/api/recent?platforms=binance_square") as resp:
                events = (await resp.json())["events"]
                assert [(e["seq"], e["action"]) for e in events] == [(13, "tweet"), (14, "translation")]
                assert events[1]["source_seq"] == 13
                assert events[1]["tweet_url"] == "https://www.binance.com/en-US/square/post/401124081477526"

            async with client.get("/api/health") as resp:
                state = await resp.json()
                assert state["translation_scope"] == "matched"
                assert state["translations_matched"] == 2
                assert state["translations_dropped"] == 1

    asyncio.run(run())


def test_translation_scopes_personal_and_all():
    # personal scope ignores public channel sources and only correlates PERSONAL channels.
    bus_personal = Bus(EventBuffer(baseline=0), translation_scope="personal")
    pub_post = normalize("twitter_monitor_basic", sample(i="pub-1", u={"s": "GlobalUser"}), 1)
    priv_post = normalize(CHANNEL, sample(i="priv-1", u={"s": "MyFollow"}), 2)
    bus_personal.publish(pub_post)
    bus_personal.publish(priv_post)
    bus_personal.publish(normalize("twitter_monitor_translation", {"ei": "pub-1", "l": "zh-CN", "c": "全局译文"}, 3))
    bus_personal.publish(normalize("twitter_monitor_translation", {"ei": "priv-1", "l": "zh-CN", "c": "个人译文"}, 4))
    tr_items = [json.loads(r.json()) for r in bus_personal.buffer.recent(Filters.from_query({"types": "translation"}), 10)]
    assert len(tr_items) == 1
    assert tr_items[0]["internal_id"] == "priv-1" and tr_items[0]["author_handle"] == "myfollow"

    # all scope still enriches matched translations AND passes through unmatched translations.
    bus_all = Bus(EventBuffer(baseline=0), translation_scope="all")
    bus_all.publish(priv_post)
    bus_all.publish(normalize("twitter_monitor_translation", {"ei": "priv-1", "l": "zh-CN", "c": "已关联"}, 5))
    bus_all.publish(normalize("twitter_monitor_translation", {"ei": "unmatched-1", "l": "zh-CN", "c": "未关联"}, 6))
    tr_all = [json.loads(r.json()) for r in bus_all.buffer.recent(Filters.from_query({"types": "translation"}), 10)]
    assert len(tr_all) == 2
    assert tr_all[0]["author_handle"] == "myfollow" and tr_all[0]["source_channel"] == CHANNEL
    assert tr_all[1]["internal_id"] == "unmatched-1" and tr_all[1]["author_handle"] is None


def test_event_buffer_snapshot_roundtrip_and_corruption_fallback(tmp_path):
    snap = tmp_path / "state.json"
    buf = EventBuffer(capacity=3, baseline=100)
    for idx in range(4):
        buf.add(normalize(CHANNEL, sample(i=f"snap-{idx}", c={"t": f"msg-{idx}"}), 100 + idx))
    assert buf.bounds() == {"oldest_seq": 102, "latest_seq": 104}
    buf.save_snapshot(snap)
    assert (snap.stat().st_mode & 0o777) == 0o600

    restored = EventBuffer(capacity=3, baseline=0)
    assert restored.load_snapshot(snap) is True
    assert restored.bounds() == {"oldest_seq": 102, "latest_seq": 104}
    assert [r.seq for r in restored.after(101, Filters())] == [102, 103, 104]
    # Duplicate detection and contiguous seq continue seamlessly after restore.
    assert restored.add(normalize(CHANNEL, sample(i="snap-3", c={"t": "msg-3"}), 103)) is None
    next_rec = restored.add(normalize(CHANNEL, sample(i="snap-4", c={"t": "msg-4"}), 104))
    assert next_rec.seq == 105
    assert [r.seq for r in restored.after(102, Filters())] == [103, 104, 105]

    # Corrupted snapshot falls back cleanly without raising.
    snap.write_text("{not-json")
    broken = EventBuffer(capacity=3, baseline=50)
    assert broken.load_snapshot(snap) is False
    assert broken.seq == 50


def test_bus_state_persistence_subscriber_limit_details_cache_and_auth_refresh(tmp_path):
    from gmgn_social_monitor.following import FollowingError

    snap = tmp_path / "bus-state.json"
    details_calls = []
    auth_triggers = []

    def details_op(creds):
        details_calls.append(creds)
        return [{"handle": "alice", "name": "Alice"}]

    def failing_quota(creds, chain):
        raise FollowingError("quota_http_401", 502)

    async def run():
        bus1 = Bus(
            EventBuffer(capacity=10, baseline=500),
            following_ops={"details": details_op, "quota": failing_quota},
            max_subscribers=1,
            state_file=str(snap),
            on_auth_failure=lambda: auth_triggers.append(1),
        )
        bus1.credentials = credential_set(int(time.time()) + 300)
        bus1.status.update(ws_connected=True)
        bus1.publish(normalize(CHANNEL, sample(i="persist-1"), 1))
        async with TestClient(TestServer(make_app(bus1))) as client:
            # Details cache avoids redundant upstream calls until refresh=1.
            async with client.get("/api/following?details=1") as r1:
                assert r1.status == 200 and (await r1.json())["count"] == 1
            async with client.get("/api/following?details=1") as r2:
                assert r2.status == 200
            async with client.get("/api/following?details=1&refresh=1") as r3:
                assert r3.status == 200
            assert len(details_calls) == 2

            # Upstream 401 from following API triggers early refresh callback.
            async with client.get("/api/following/quota") as rq:
                assert rq.status == 502
            assert len(auth_triggers) == 1

            # Subscriber cap rejects excess concurrent streams with 503.
            async with client.ws_connect("/ws") as ws1:
                async with client.get("/events") as rejected:
                    assert rejected.status == 503
                    assert (await rejected.json())["error"] == "too_many_subscribers"
                assert ws1 is not None

            # Health exposes extended observability fields.
            async with client.get("/api/health") as rh:
                h = await rh.json()
                assert h["channel_counts"][CHANNEL] == 1
                assert h["reauth_required"] is False
                assert h["refresh_token_expiring_soon"] is True
                assert h["replay_gaps"] == 0
                assert h["dropped_events"] == 0
                assert h["rss_mib"] > 0

        # Snapshot was written on shutdown; a fresh Bus restores it cleanly.
        assert snap.exists()
        bus2 = Bus(EventBuffer(capacity=10, baseline=0), state_file=str(snap))
        async with TestClient(TestServer(make_app(bus2))) as client2:
            async with client2.get("/api/recent?after_seq=500") as resp:
                body = await resp.json()
                assert [e["seq"] for e in body["events"]] == [501]

    asyncio.run(run())


def test_session_pool_reuses_rotates_and_discards_unhealthy_sessions():
    from gmgn_social_monitor.bus import _SessionPool
    from gmgn_social_monitor.following import FollowingError

    created = []
    closed = []

    class FakeSession:
        def __init__(self, idx):
            self.idx = idx

        def close(self):
            closed.append(self.idx)

    def factory():
        sess = FakeSession(len(created) + 1)
        created.append(sess.idx)
        return sess

    pool = _SessionPool(factory=factory, max_size=2, max_uses=2, max_age=60.0)
    # 1st and 2nd calls reuse session #1, then max_uses=2 retires it.
    assert pool.run(lambda s: s.idx) == 1
    with pytest.raises(FollowingError):
        pool.run(lambda s: (_ for _ in ()).throw(FollowingError("invalid_handle", 404)))
    assert closed == [1]

    # Transport error immediately discards session #2.
    with pytest.raises(OSError):
        pool.run(lambda s: (_ for _ in ()).throw(OSError("reset")))
    assert closed == [1, 2]

    # Session #3 is reused and then cleaned up on pool.close().
    assert pool.run(lambda s: s.idx) == 3
    pool.close()
    assert closed == [1, 2, 3]


def test_sd_notify_and_watchdog_lifecycle(tmp_path, monkeypatch):
    import socket

    sock_path = str(tmp_path / "notify.sock")
    received = []
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(sock_path)
    srv.settimeout(0.2)
    monkeypatch.setenv("NOTIFY_SOCKET", sock_path)
    monkeypatch.setenv("WATCHDOG_USEC", "200000")  # 0.2s -> clamped to 1.0s interval

    async def run():
        bus = Bus()
        app = make_app(bus, enable_sd_notify=True)
        async with TestClient(TestServer(app)):
            await asyncio.sleep(0.05)
        for _ in range(5):
            try:
                received.append(srv.recv(1024).decode("utf-8"))
            except TimeoutError:
                break

    try:
        asyncio.run(run())
    finally:
        srv.close()

    assert "READY=1" in received
    assert "WATCHDOG=1" in received
    assert "STOPPING=1" in received
