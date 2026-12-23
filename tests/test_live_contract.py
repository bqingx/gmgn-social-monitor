"""Opt-in read-only live contract checks against GMGN (run via: pytest -m live -v).

These tests never mutate any account state (no follow/unfollow/remark writes, no posts, no
trades). They detect upstream auth/API/schema drift early before making protocol changes.
"""
import time
from urllib.parse import urlencode
import warnings

import pytest

import gmgn_social_monitor.credentials as gc
from gmgn_social_monitor.events import normalize
from gmgn_social_monitor.following import get_quota, list_following, list_remarks, search_users
from gmgn_social_monitor.listener import WS_URL, gmgn_session, params

pytestmark = pytest.mark.live

KNOWN_HTTP_TOP_KEYS = {
    "id", "platform", "tw_type", "sub_tw_type", "tweet_id", "complete", "tw_timestamp",
    "user", "user_tags", "content", "article", "translation", "profile", "action",
    "source_id", "source_user", "source_content", "source_article",
    "quoted_tweet_id", "quoted_user", "quoted_content", "quoted_article",
    "source_quoted_tweet_id", "source_quoted_user", "source_quoted_content", "source_quoted_article",
    "tw_token_type", "token", "tokens", "cas", "lang",
}


def _live_credentials_or_skip():
    store = gc.CredentialFile()
    try:
        creds = store.load()
    except gc.RequestError as exc:
        pytest.skip(f"No readable local credentials ({exc})")
    if creds.expires <= time.time():
        pytest.skip("Local access_token expired; run gmgn-credentials --refresh first")
    return creds


def test_live_hufu_dpop_and_telegram_login_endpoints():
    """Verify Hufu timestamp, DPoP proof acceptance, and TG login reachability without credentials."""
    jwk = gc.generate_dpop_jwk()
    dummy_creds = gc.Credentials(
        access_token="eyJ.eyJleHAiOjEwMH0.sig",
        refresh_token="dummy.refresh.token",
        device_id="00000000-0000-4000-8000-000000000001",
        fp_did="0" * 32,
        client_id=gc.DEFAULT_CLIENT_ID,
        dpop_jwk=jwk,
    )
    with gmgn_session() as session:
        offset = gc.hufu_clock_offset(session)
        assert -300 <= offset <= 300

        # A valid DPoP signature with a dummy refresh token must pass proof checks and fail only on RT (-16202).
        with pytest.raises(gc.RequestError, match=r"^refresh_code_-16202$"):
            gc.refresh(session, dummy_creds)

        # TG login endpoint must pass Cloudflare + PKCE/dpop_jkt checks and fail only on expired dummy code (-101302).
        with pytest.raises(SystemExit, match="登录链接已过期"):
            gc.login_with_telegram(
                session,
                "https://gmgn.ai/tglogin?user_id=00000000-0000-0000-0000-000000000000&code=dummy",
            )


def test_live_websocket_handshake_uses_working_impersonation():
    """The configured TLS profile must pass Cloudflare's WebSocket upgrade in production."""
    jwk = gc.generate_dpop_jwk()
    dummy_creds = gc.Credentials(
        access_token="eyJ.eyJleHAiOjEwMH0.sig",
        refresh_token="dummy.refresh.token",
        device_id="00000000-0000-4000-8000-000000000001",
        fp_did="0" * 32,
        client_id=gc.DEFAULT_CLIENT_ID,
        dpop_jwk=jwk,
    )
    with gmgn_session() as session:
        ws = session.ws_connect(
            f"{WS_URL}?{urlencode(params(dummy_creds))}",
            headers={"Origin": gc.ORIGIN}, timeout=8, allow_redirects=False,
        )
        ws.close(timeout=1)


def test_live_messages_normalize_and_schema_drift():
    """Fetch read-only samples across platforms, ensure zero unknowns, and warn on new upstream keys."""
    creds = _live_credentials_or_skip()
    headers = {**gc.HEADERS, "Authorization": f"Bearer {creds.access_token}"}
    unknown_keys = set()
    checked = 0

    with gmgn_session() as session:
        for label, extra in [
            ("mine", {"mine": 1}),
            ("binance_square", {"user_tags": "binance_square"}),
            ("instagram", {"user_tags": "instagram"}),
        ]:
            response = session.get(
                f"{gc.ORIGIN}/vas/api/v1/twitter/messages",
                params={**params(creds), "has_token": 0, "tw_types": "tweet", **extra},
                headers=headers,
                timeout=10,
                allow_redirects=False,
            )
            assert response.status_code == 200, f"{label}: HTTP {response.status_code}"
            body = response.json()
            assert body.get("code") == 0, f"{label}: code={body.get('code')}"
            items = body.get("data") or []
            assert isinstance(items, list)
            for item in items:
                if not isinstance(item, dict):
                    continue
                checked += 1
                unknown_keys.update(set(item.keys()) - KNOWN_HTTP_TOP_KEYS)
                event = normalize("twitter_monitor_basic", item, time.time(), creds.secrets)
                assert event["event_type"] != "unknown", f"{label}: unknown event_type"
                assert event["action"] != "unknown", f"{label}: unknown action"
                assert event["tweet_url"], f"{label}: missing tweet_url for platform={event['platform']}"

    assert checked > 0
    if unknown_keys:
        warnings.warn(
            f"GMGN messages schema drift detected; new top-level keys: {sorted(unknown_keys)}",
            stacklevel=1,
        )


def test_live_following_read_apis():
    """Verify read-only following list, remarks, quota, and exact search contracts."""
    creds = _live_credentials_or_skip()
    with gmgn_session() as session:
        users = list_following(session, creds)
        remarks = list_remarks(session, creds)
        quota = get_quota(session, creds)
        hits = search_users(session, creds, "elonmusk", exact=True, limit=5)

    assert isinstance(users, list)
    assert isinstance(remarks, list)
    assert isinstance(quota, dict) and "limit" in quota and "usage" in quota
    assert isinstance(hits, list) and any(
        isinstance(item, dict) and str(item.get("handle", "")).lower() == "elonmusk"
        for item in hits
    )
