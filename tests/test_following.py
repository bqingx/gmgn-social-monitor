"""Tests for GMGN following list CRUD (upstream wrappers, CLI, and bus HTTP API)."""
import asyncio
import json
import time

from aiohttp.test_utils import TestClient, TestServer
import pytest

from gmgn_social_monitor.bus import Bus, make_app
from gmgn_social_monitor.credentials import CredentialFile
import gmgn_social_monitor.following as following_mod
from gmgn_social_monitor.following import (
    FollowingError,
    MONITOR_QUOTA,
    REMARK_IMPORT,
    REMARK_LIST,
    REMARK_OPERATE,
    USER_IMPORT,
    USER_IMPORT_STATUS,
    USER_MINE,
    USER_OPERATE,
    USER_SEARCH,
    delete_remark,
    export_following_backup,
    follow_user,
    get_quota,
    import_following,
    import_remarks,
    list_following_enriched,
    normalize_chain,
    normalize_color,
    normalize_handle,
    normalize_platform,
    restore_following_backup,
    search_users,
    set_remark,
    unfollow_user,
)
from gmgn_social_monitor.listener import FOLLOWING
from test_listener import credential_set


class Response:
    def __init__(self, body, status=200):
        self.body = body
        self.status_code = status

    def json(self):
        return self.body


class MockSession:
    def __init__(self, get_responses=(), post_responses=()):
        self._get = iter(get_responses)
        self._post = iter(post_responses)
        self.get_calls = []
        self.post_calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        return next(self._get)

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        return next(self._post)


def live_creds():
    return credential_set(int(time.time()) + 3600)


def test_validators_accept_valid_and_reject_invalid_inputs():
    assert normalize_handle(" @Alice ") == "Alice"
    assert normalize_platform(None) == 0
    assert normalize_platform("1") == 1
    assert normalize_platform("truth_social") == 1
    assert normalize_platform("TruthSocial") == 1
    assert normalize_platform("binance_square") == 2
    assert normalize_platform("ig") == 4
    assert normalize_platform("x") == 0
    assert normalize_chain("BSC") == "bsc"
    assert normalize_color("#aAbB00") == "#aAbB00"

    for fn, bad in [
        (normalize_handle, ""),
        (normalize_handle, "bad handle"),
        (normalize_platform, True),
        (normalize_platform, -1),
        (normalize_platform, "unknown_platform"),
        (normalize_chain, "../bad"),
        (normalize_color, "red"),
    ]:
        with pytest.raises(FollowingError) as exc:
            fn(bad)
        assert exc.value.status == 400


def test_follow_user_resolves_user_id_and_maps_business_errors():
    creds = live_creds()
    session = MockSession(
        get_responses=[
            Response({"code": 0, "data": {"users": [
                {"handle": "alice", "user_id": "1001", "platform": 0},
            ]}}),
        ],
        post_responses=[
            Response({"code": 0, "data": {}}),
        ],
    )
    result = follow_user(session, creds, "@alice", chain="bsc")
    assert result == {
        "handle": "alice", "platform": 0, "platform_name": "twitter", "chain": "bsc",
        "twitter_user_id": "1001", "followed": True,
    }
    assert session.get_calls[0][0] == USER_SEARCH
    assert session.get_calls[0][1]["params"]["exact"] == 1
    post_url, post_kw = session.post_calls[0]
    assert post_url == USER_OPERATE
    assert post_kw["params"]["chain"] == "bsc"
    assert post_kw["json"] == {
        "handle": "alice", "op": "add", "chain": "bsc",
        "platform": 0, "twitter_user_id": "1001",
    }

    for code, expected_reason, expected_status in [
        (0x2628111, "vip_level_required", 403),
        (0x2628112, "quota_exceeded", 429),
        (0x2628113, "invalid_handle", 404),
        (0x2628115, "already_followed", 409),
    ]:
        err_sess = MockSession(post_responses=[Response({"code": code, "data": None})])
        with pytest.raises(FollowingError) as exc:
            follow_user(err_sess, creds, "alice", twitter_user_id="1001")
        assert (exc.value.reason, exc.value.status) == (expected_reason, expected_status)


def test_unfollow_user_resolves_twitter_user_id_from_following_list():
    creds = live_creds()
    session = MockSession(
        get_responses=[
            Response({"code": 0, "data": {"users": [
                {"handle": "Alice", "twitter_user_id": "1001", "platform": 0},
            ], "page_token": ""}}),
        ],
        post_responses=[Response({"code": 0, "data": {}})],
    )
    result = unfollow_user(session, creds, "@alice")
    assert result["followed"] is False and result["twitter_user_id"] == "1001"
    assert session.get_calls[0][0] == FOLLOWING
    assert session.post_calls[0][1]["json"] == {
        "handle": "alice", "op": "remove", "chain": "sol",
        "platform": 0, "twitter_user_id": "1001",
    }


def test_import_following_polls_until_done():
    creds = live_creds()
    session = MockSession(
        post_responses=[Response({"code": 0, "data": {"task_id": "task-9"}})],
        get_responses=[
            Response({"code": 0, "data": {"status": "running"}}),
            Response({"code": 0, "data": {
                "status": "done", "success": ["alice"], "fail": ["nobody"],
                "success_user": [{"handle": "alice"}],
            }}),
        ],
    )
    result = import_following(session, creds, ["@alice", "alice", "nobody"], poll_interval=0)
    assert result["task_id"] == "task-9"
    assert result["success"] == ["alice"] and result["fail"] == ["nobody"]
    assert session.post_calls[0][0] == USER_IMPORT
    assert session.post_calls[0][1]["json"] == {"handles": ["alice", "nobody"]}
    assert session.get_calls[0][0] == USER_IMPORT_STATUS


def test_set_remark_picks_add_update_or_delete():
    creds = live_creds()
    # Add when no existing remark
    add_sess = MockSession(
        get_responses=[Response({"code": 0, "data": {"remarks": []}})],
        post_responses=[Response({"code": 0, "data": {}})],
    )
    added = set_remark(add_sess, creds, "@alice", "alpha", color="#112233")
    assert added["op"] == "add"
    assert add_sess.post_calls[0][0] == REMARK_OPERATE
    assert add_sess.post_calls[0][1]["json"] == {
        "op": "add", "platform": 0, "handle": "alice", "color": "#112233", "remark": "alpha",
    }

    # Update when existing remark matches handle & platform
    upd_sess = MockSession(
        get_responses=[Response({"code": 0, "data": {"remarks": [
            {"handle": "Alice", "platform": 0, "remark": "old"},
        ]}})],
        post_responses=[Response({"code": 0, "data": {}})],
    )
    updated = set_remark(upd_sess, creds, "alice", "new")
    assert updated["op"] == "update"
    assert upd_sess.post_calls[0][1]["json"]["op"] == "update"

    # Empty remark delegates to delete
    del_sess = MockSession(post_responses=[Response({"code": 0, "data": {}})])
    deleted = set_remark(del_sess, creds, "alice", "   ")
    assert deleted["op"] == "delete"
    assert del_sess.post_calls[0][1]["json"] == {"op": "delete", "platform": 0, "handle": "alice"}


def test_list_following_enriched_merges_mine_and_remarks():
    creds = live_creds()
    session = MockSession(get_responses=[
        Response({"code": 0, "data": {"users": [
            {"handle": "alice", "twitter_user_id": "1", "platform": 0},
        ], "page_token": ""}}),
        Response({"code": 0, "data": {"users": [
            {"handle": "alice", "user_id": "1", "platform": 0, "name": "Alice", "user_tags": ["kol"]},
        ], "page_token": ""}}),
        Response({"code": 0, "data": {"remarks": [
            {"handle": "alice", "user_id": "1", "platform": 0, "remark": "tier1", "color": "#F8B951"},
        ]}}),
    ])
    enriched = list_following_enriched(session, creds)
    assert enriched == [{
        "handle": "alice", "twitter_user_id": "1", "platform": 0, "platform_name": "twitter",
        "name": "Alice", "user_tags": ["kol"], "remark": "tier1", "color": "#F8B951",
    }]
    assert [call[0] for call in session.get_calls] == [FOLLOWING, USER_MINE, REMARK_LIST]


def test_quota_and_search_users():
    creds = live_creds()
    session = MockSession(get_responses=[
        Response({"code": 0, "data": {"limit": 500, "usage": 97}}),
        Response({"code": 0, "data": {"users": [{"handle": "elonmusk", "user_id": "44196397"}]}}),
    ])
    assert get_quota(session, creds, chain="sol") == {"limit": 500, "usage": 97}
    assert search_users(session, creds, "@elonmusk", exact=True, limit=5) == [
        {"handle": "elonmusk", "user_id": "44196397"},
    ]
    assert session.get_calls[0][0] == MONITOR_QUOTA


def test_bus_following_crud_http_endpoints_and_cache_invalidation():
    async def run():
        fetch_count = [0]
        state_users = [{"handle": "alice", "twitter_user_id": "1", "platform": 0}]
        state_remarks = [{"handle": "alice", "platform": 0, "remark": "note1", "color": "#F8B951"}]

        def fetch_following(creds):
            fetch_count[0] += 1
            return list(state_users)

        def op_follow(creds, handle, platform, chain, uid):
            if handle == "dup":
                raise FollowingError("already_followed", 409)
            entry = {"handle": handle, "twitter_user_id": uid or "2", "platform": platform}
            state_users.append(entry)
            return {**entry, "chain": chain, "followed": True}

        def op_unfollow(creds, handle, platform, chain, uid):
            state_users[:] = [u for u in state_users if u["handle"] != handle]
            return {"handle": handle, "platform": platform, "chain": chain, "twitter_user_id": uid, "followed": False}

        def op_set_remark(creds, handle, remark, platform, color):
            if not remark:
                state_remarks[:] = [r for r in state_remarks if r["handle"] != handle]
                return {"handle": handle, "platform": platform, "remark": "", "op": "delete"}
            state_remarks.append({"handle": handle, "platform": platform, "remark": remark, "color": color})
            return {"handle": handle, "platform": platform, "remark": remark, "color": color, "op": "add"}

        def op_del_remark(creds, handle, platform):
            state_remarks[:] = [r for r in state_remarks if r["handle"] != handle]
            return {"handle": handle, "platform": platform, "remark": "", "op": "delete"}

        bus = Bus(
            fetch_following=fetch_following,
            following_ops={
                "details": lambda creds: [{**u, "remark": "note1"} for u in state_users],
                "search": lambda creds, q, exact, limit: [{"handle": q, "followed": False}],
                "remarks": lambda creds: list(state_remarks),
                "quota": lambda creds, chain: {"limit": 500, "usage": len(state_users)},
                "follow": op_follow,
                "import": lambda creds, handles: {"task_id": "t1", "status": "done", "success": handles, "fail": []},
                "unfollow": op_unfollow,
                "set_remark": op_set_remark,
                "delete_remark": op_del_remark,
            },
        )
        async with TestClient(TestServer(make_app(bus))) as client:
            # 503 before credentials load
            async with client.post("/api/following", json={"handle": "bob"}) as resp:
                assert resp.status == 503

            bus.credentials = live_creds()

            # Prime following cache
            async with client.get("/api/following") as resp:
                assert (await resp.json())["count"] == 1
            assert fetch_count[0] == 1

            # Details endpoint
            async with client.get("/api/following?details=1") as resp:
                assert (await resp.json())["users"][0]["remark"] == "note1"

            # Search, remarks, quota
            async with client.get("/api/following/search?handle=bob&exact=1&limit=5") as resp:
                assert (await resp.json()) == {"users": [{"handle": "bob", "followed": False}], "count": 1}
            async with client.get("/api/following/remarks") as resp:
                assert (await resp.json())["count"] == 1
            async with client.get("/api/following/quota?chain=sol") as resp:
                assert (await resp.json()) == {"limit": 500, "usage": 1}

            # Add follow with remark invalidates cache
            async with client.post("/api/following", json={"handle": "bob", "remark": "newbie"}) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["followed"] is True and data["remark_result"]["remark"] == "newbie"
            async with client.get("/api/following") as resp:
                assert (await resp.json())["count"] == 2
            assert fetch_count[0] == 2

            # Duplicate follow returns 409
            async with client.post("/api/following", json={"handle": "dup"}) as resp:
                assert resp.status == 409
                assert (await resp.json()) == {"error": "already_followed"}

            # Batch import
            async with client.post("/api/following", json={"handles": ["carol", "dave"]}) as resp:
                assert resp.status == 200
                assert (await resp.json())["success"] == ["carol", "dave"]

            # Update & delete remark
            async with client.put("/api/following/bob/remark", json={"remark": "vip", "color": "#00FF00"}) as resp:
                assert resp.status == 200 and (await resp.json())["remark"] == "vip"
            async with client.delete("/api/following/bob/remark") as resp:
                assert resp.status == 200 and (await resp.json())["op"] == "delete"

            # Unfollow invalidates cache (also accepts platform name alias)
            async with client.delete("/api/following/bob?platform=twitter&chain=sol") as resp:
                assert resp.status == 200 and (await resp.json())["followed"] is False
            async with client.get("/api/following") as resp:
                assert (await resp.json())["count"] == 1
            assert fetch_count[0] == 3

            # Cross-site Sec-Fetch-Site rejected
            async with client.post(
                "/api/following", json={"handle": "evil"},
                headers={"Sec-Fetch-Site": "cross-site"},
            ) as resp:
                assert resp.status == 403

    asyncio.run(run())


def test_following_cli_commands_and_secret_redaction(tmp_path, monkeypatch, capsys):
    path = tmp_path / "gmgn.json"
    creds = live_creds()
    CredentialFile(path).install(creds)

    session = MockSession(
        get_responses=[
            Response({"code": 0, "data": {"users": [
                {"handle": "alice", "twitter_user_id": "1", "platform": 0, "secret": creds.access_token},
            ], "page_token": ""}}),
            Response({"code": 0, "data": {"limit": 500, "usage": 1}}),
        ],
        post_responses=[
            Response({"code": 0, "data": {}}),
        ],
    )
    monkeypatch.setattr(following_mod, "gmgn_session", lambda: session)

    assert following_mod.main(["--file", str(path), "--json", "list"]) == 0
    out = capsys.readouterr().out
    assert creds.access_token not in out
    assert json.loads(out)["count"] == 1

    assert following_mod.main(["--file", str(path), "quota"]) == 0
    assert "已用 1 / 上限 500" in capsys.readouterr().out

    assert following_mod.main(["--file", str(path), "remark", "alice", "--delete"]) == 0
    assert "已删除 @alice 的备注" in capsys.readouterr().out


def test_export_and_restore_following_backup_and_cli(tmp_path, monkeypatch, capsys):
    creds = live_creds()
    exp_sess = MockSession(get_responses=[
        Response({"code": 0, "data": {"users": [
            {"handle": "alice", "twitter_user_id": "1", "platform": 0},
            {"handle": "realdonaldtrump", "twitter_user_id": "2", "platform": 1},
        ], "page_token": ""}}),
        Response({"code": 0, "data": {"remarks": [
            {"handle": "alice", "platform": 0, "remark": "core", "color": "#F8B951"},
        ]}}),
    ])
    backup = export_following_backup(exp_sess, creds)
    assert backup["version"] == 1
    assert len(backup["users"]) == 2 and backup["users"][0]["remark"] == "core"
    assert backup["users"][1]["platform_name"] == "truth_social"

    # Dry-run restore computes exact diff without any POST
    dry_sess = MockSession(get_responses=[
        Response({"code": 0, "data": {"users": [
            {"handle": "alice", "twitter_user_id": "1", "platform": 0},
        ], "page_token": ""}}),
        Response({"code": 0, "data": {"remarks": []}}),
    ])
    plan = restore_following_backup(dry_sess, creds, backup, dry_run=True)
    assert plan["dry_run"] is True and plan["skipped_users"] == 1
    assert [u["handle"] for u in plan["missing_users"]] == ["realdonaldtrump"]
    assert len(plan["remarks_to_import"]) == 1
    assert dry_sess.post_calls == []

    # Live restore follows missing non-Twitter user + batch imports remarks
    backup_multi = {
        "version": 1,
        "users": [
            {"handle": "alice", "platform": 0},
            {"handle": "bob", "platform": 0},
            {"handle": "carol", "platform": 0},
            {"handle": "realdonaldtrump", "platform": 1, "twitter_user_id": "2"},
        ],
        "remarks": [
            {"handle": "bob", "platform": 0, "remark": "new-note", "color": "#00FF00"},
        ],
    }
    res_sess = MockSession(
        get_responses=[
            Response({"code": 0, "data": {"users": [
                {"handle": "alice", "twitter_user_id": "1", "platform": 0},
            ], "page_token": ""}}),
            Response({"code": 0, "data": {"remarks": []}}),
            Response({"code": 0, "data": {"status": "done", "success": ["bob", "carol"], "fail": []}}),
        ],
        post_responses=[
            Response({"code": 0, "data": {"task_id": "imp-1"}}),
            Response({"code": 0, "data": {}}),
            Response({"code": 0, "data": {}}),
        ],
    )
    summary = restore_following_backup(res_sess, creds, backup_multi, poll_interval=0)
    assert summary["followed"] == ["bob", "carol", "realdonaldtrump"]
    assert summary["skipped_users"] == 1 and summary["remarks_imported"] == 1
    assert [c[0] for c in res_sess.post_calls] == [USER_IMPORT, USER_OPERATE, REMARK_IMPORT]

    # CLI export -o and restore --dry-run
    cred_path = tmp_path / "gmgn.json"
    out_file = tmp_path / "backup.json"
    CredentialFile(cred_path).install(creds)
    cli_sess = MockSession(get_responses=[
        Response({"code": 0, "data": {"users": [
            {"handle": "alice", "twitter_user_id": "1", "platform": 0},
        ], "page_token": ""}}),
        Response({"code": 0, "data": {"remarks": []}}),
        Response({"code": 0, "data": {"users": [], "page_token": ""}}),
        Response({"code": 0, "data": {"remarks": []}}),
    ])
    monkeypatch.setattr(following_mod, "gmgn_session", lambda: cli_sess)
    assert following_mod.main(["--file", str(cred_path), "export", "-o", str(out_file)]) == 0
    assert out_file.exists() and "已导出 1 个关注账号" in capsys.readouterr().out
    assert following_mod.main(["--file", str(cred_path), "restore", str(out_file), "--dry-run"]) == 0
    assert "预演结果：将新增关注 1 个" in capsys.readouterr().out


def test_bus_export_and_restore_http_endpoints():
    async def run():
        restored_calls = []
        bus = Bus(
            following_ops={
                "export": lambda creds: {"version": 1, "users": [{"handle": "alice", "platform": 0}], "remarks": []},
                "restore": lambda creds, b, chain, dry: (
                    restored_calls.append((chain, dry)),
                    {"dry_run": dry, "followed": [] if dry else ["bob"], "remarks_imported": 0},
                )[1],
            },
        )
        bus.credentials = live_creds()
        bus.following_cache = {"users": [], "count": 0}
        async with TestClient(TestServer(make_app(bus))) as client:
            async with client.get("/api/following/export") as resp:
                assert resp.status == 200 and (await resp.json())["version"] == 1
            async with client.post("/api/following/restore?dry_run=1", json={"users": []}) as resp:
                assert resp.status == 200 and (await resp.json())["dry_run"] is True
                assert bus.following_cache is not None
            async with client.post("/api/following/restore?chain=bsc", json={"users": []}) as resp:
                assert resp.status == 200 and (await resp.json())["followed"] == ["bob"]
                assert bus.following_cache is None
        assert restored_calls == [("sol", True), ("bsc", False)]

    asyncio.run(run())
