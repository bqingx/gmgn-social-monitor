"""Manage GMGN's personal X/social following list and remarks (CRUD + CLI).

Provides upstream API wrappers shared by `gmgn_social_monitor.bus` and a standalone CLI that reads
GMGN_CREDENTIALS_FILE (without mutating or holding `<file>.lock`, so it can run safely
alongside a running bus).
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time

from gmgn_social_monitor.credentials import CredentialFile, HEADERS, ORIGIN, RequestError, expiry
from gmgn_social_monitor.events import parse_platform, platform_name, redact_record
from gmgn_social_monitor.listener import following_users, gmgn_session, params

USER_MINE = f"{ORIGIN}/vas/api/v1/twitter/user/mine"
USER_SEARCH = f"{ORIGIN}/vas/api/v1/twitter/user/search"
USER_OPERATE = f"{ORIGIN}/vas/api/v1/twitter/user/operate"
USER_IMPORT = f"{ORIGIN}/vas/api/v1/twitter/user/import"
USER_IMPORT_STATUS = f"{ORIGIN}/vas/api/v1/twitter/user/import/status"
REMARK_LIST = f"{ORIGIN}/vas/api/v1/twitter/user/remark"
REMARK_OPERATE = f"{ORIGIN}/vas/api/v1/twitter/user/remark/operate"
REMARK_IMPORT = f"{ORIGIN}/vas/api/v1/twitter/user/remark/import"
MONITOR_QUOTA = f"{ORIGIN}/vas/api/v1/twitter/monitor/quota"

DEFAULT_CHAIN = "sol"
DEFAULT_PLATFORM = 0
DEFAULT_COLOR = "#F8B951"
MAX_REMARK_LENGTH = 2000
MAX_IMPORT_HANDLES = 200
COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
CHAIN_RE = re.compile(r"^[a-z0-9_-]{1,20}$")

OPERATE_ERRORS = {
    0x2628111: ("vip_level_required", 403),
    0x2628112: ("quota_exceeded", 429),
    0x2628113: ("invalid_handle", 404),
    0x2628114: ("backend_quota_exceeded", 429),
    0x2628115: ("already_followed", 409),
}


class FollowingError(RequestError):
    def __init__(self, reason, status=502):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def normalize_handle(handle):
    if not isinstance(handle, str):
        raise FollowingError("invalid_handle", 400)
    cleaned = handle.strip().lstrip("@").strip()
    if not cleaned or len(cleaned) > 100 or any(ch.isspace() for ch in cleaned):
        raise FollowingError("invalid_handle", 400)
    return cleaned


def normalize_platform(platform):
    try:
        return parse_platform(platform, default=DEFAULT_PLATFORM)
    except ValueError:
        raise FollowingError("invalid_platform", 400) from None


def normalize_chain(chain):
    if chain is None or chain == "":
        return DEFAULT_CHAIN
    if not isinstance(chain, str):
        raise FollowingError("invalid_chain", 400)
    cleaned = chain.strip().lower()
    if not CHAIN_RE.match(cleaned):
        raise FollowingError("invalid_chain", 400)
    return cleaned


def normalize_color(color):
    if color is None or color == "":
        return DEFAULT_COLOR
    if not isinstance(color, str) or not COLOR_RE.match(color.strip()):
        raise FollowingError("invalid_color", 400)
    return color.strip()


def _auth_headers(credentials):
    return {**HEADERS, "Authorization": f"Bearer {credentials.access_token}"}


def _api_data(response, operation):
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and type(body.get("code")) is int:
        code = body["code"]
        if response.status_code == 200 and code == 0:
            return body.get("data")
        if code in OPERATE_ERRORS:
            reason, status = OPERATE_ERRORS[code]
            raise FollowingError(reason, status)
        if response.status_code in (401, 403):
            raise FollowingError(f"{operation}_http_{response.status_code}", 502)
        raise FollowingError(f"{operation}_code_{code}", 502)
    if response.status_code != 200:
        raise FollowingError(f"{operation}_http_{response.status_code}", 502)
    raise FollowingError(f"{operation}_invalid_response", 502)


def list_following(session, credentials):
    return following_users(session, credentials)


def list_following_details(session, credentials, *, handle=None):
    query = {**params(credentials), "limit": 50}
    if handle:
        query["handle"] = normalize_handle(handle)
    users, pages = [], set()
    while True:
        response = session.get(
            USER_MINE,
            params=query,
            headers=_auth_headers(credentials),
            timeout=8,
            allow_redirects=False,
        )
        data = _api_data(response, "following_details")
        if not isinstance(data, dict) or not isinstance(data.get("users"), list):
            raise FollowingError("following_details_invalid_response", 502)
        users.extend(data["users"])
        cursor = data.get("page_token")
        if not cursor:
            return users
        if not isinstance(cursor, str) or cursor in pages or len(pages) >= 99:
            raise FollowingError("following_details_invalid_page_token", 502)
        pages.add(cursor)
        query["page_token"] = cursor


def list_remarks(session, credentials):
    response = session.get(
        REMARK_LIST,
        params=params(credentials),
        headers=_auth_headers(credentials),
        timeout=8,
        allow_redirects=False,
    )
    data = _api_data(response, "remarks")
    if not isinstance(data, dict) or not isinstance(data.get("remarks"), list):
        raise FollowingError("remarks_invalid_response", 502)
    return data["remarks"]


def list_following_enriched(session, credentials):
    users = list_following(session, credentials)
    try:
        details = list_following_details(session, credentials)
    except RequestError:
        details = []
    try:
        remarks = list_remarks(session, credentials)
    except RequestError:
        remarks = []

    detail_map = {}
    for item in details:
        if not isinstance(item, dict):
            continue
        plat = item.get("platform", DEFAULT_PLATFORM)
        uid = item.get("user_id")
        handle = item.get("handle")
        if isinstance(uid, str) and uid:
            detail_map[("id", uid, plat)] = item
        if isinstance(handle, str) and handle:
            detail_map[("handle", handle.lower(), plat)] = item

    remark_map = {}
    for item in remarks:
        if not isinstance(item, dict):
            continue
        plat = item.get("platform", DEFAULT_PLATFORM)
        uid = item.get("user_id")
        handle = item.get("handle")
        if isinstance(uid, str) and uid:
            remark_map[("id", uid, plat)] = item
        if isinstance(handle, str) and handle:
            remark_map[("handle", handle.lower(), plat)] = item

    enriched = []
    for item in users:
        if not isinstance(item, dict):
            continue
        merged = dict(item)
        plat = item.get("platform", DEFAULT_PLATFORM)
        merged["platform_name"] = platform_name(plat)
        uid = item.get("twitter_user_id")
        handle = item.get("handle")
        detail = (
            detail_map.get(("id", uid, plat))
            or (detail_map.get(("handle", handle.lower(), plat)) if isinstance(handle, str) else None)
        )
        if detail:
            for field in ("name", "avatar", "user_tags", "customized"):
                if field in detail:
                    merged[field] = detail[field]
        remark = (
            remark_map.get(("id", uid, plat))
            or (remark_map.get(("handle", handle.lower(), plat)) if isinstance(handle, str) else None)
        )
        if remark:
            merged["remark"] = remark.get("remark", "")
            merged["color"] = remark.get("color")
        enriched.append(merged)
    return enriched


def search_users(session, credentials, query, *, exact=False, limit=20):
    cleaned = normalize_handle(query)
    if type(limit) is bool or type(limit) is not int or not 1 <= limit <= 50:
        raise FollowingError("invalid_limit", 400)
    req_params = {**params(credentials), "handle": cleaned, "limit": limit}
    if exact:
        req_params["exact"] = 1
    response = session.get(
        USER_SEARCH,
        params=req_params,
        headers=_auth_headers(credentials),
        timeout=8,
        allow_redirects=False,
    )
    data = _api_data(response, "search")
    if not isinstance(data, dict) or not isinstance(data.get("users"), list):
        raise FollowingError("search_invalid_response", 502)
    return data["users"]


def get_quota(session, credentials, chain=DEFAULT_CHAIN):
    cleaned_chain = normalize_chain(chain)
    response = session.get(
        MONITOR_QUOTA,
        params={**params(credentials), "chain": cleaned_chain},
        headers=_auth_headers(credentials),
        timeout=8,
        allow_redirects=False,
    )
    data = _api_data(response, "quota")
    if not isinstance(data, dict):
        raise FollowingError("quota_invalid_response", 502)
    return {"limit": data.get("limit"), "usage": data.get("usage")}


def follow_user(session, credentials, handle, *, platform=DEFAULT_PLATFORM,
                chain=DEFAULT_CHAIN, twitter_user_id=None):
    cleaned_handle = normalize_handle(handle)
    cleaned_platform = normalize_platform(platform)
    cleaned_chain = normalize_chain(chain)
    uid = twitter_user_id.strip() if isinstance(twitter_user_id, str) and twitter_user_id.strip() else None
    if uid is None:
        matches = search_users(session, credentials, cleaned_handle, exact=True, limit=10)
        for candidate in matches:
            if not isinstance(candidate, dict):
                continue
            cand_plat = candidate.get("platform", DEFAULT_PLATFORM)
            cand_handle = candidate.get("handle")
            if cand_plat == cleaned_platform and isinstance(cand_handle, str) and cand_handle.lower() == cleaned_handle.lower():
                cand_uid = candidate.get("user_id")
                if isinstance(cand_uid, str) and cand_uid:
                    uid = cand_uid
                    break
    body = {
        "handle": cleaned_handle,
        "op": "add",
        "chain": cleaned_chain,
        "platform": cleaned_platform,
    }
    if uid:
        body["twitter_user_id"] = uid
    response = session.post(
        USER_OPERATE,
        params={**params(credentials), "chain": cleaned_chain},
        headers=_auth_headers(credentials),
        json=body,
        timeout=8,
        allow_redirects=False,
    )
    _api_data(response, "follow")
    return {
        "handle": cleaned_handle,
        "platform": cleaned_platform,
        "platform_name": platform_name(cleaned_platform),
        "chain": cleaned_chain,
        "twitter_user_id": uid,
        "followed": True,
    }


def unfollow_user(session, credentials, handle, *, platform=DEFAULT_PLATFORM,
                  chain=DEFAULT_CHAIN, twitter_user_id=None):
    cleaned_handle = normalize_handle(handle)
    cleaned_platform = normalize_platform(platform)
    cleaned_chain = normalize_chain(chain)
    uid = twitter_user_id.strip() if isinstance(twitter_user_id, str) and twitter_user_id.strip() else None
    if uid is None:
        for item in list_following(session, credentials):
            if not isinstance(item, dict):
                continue
            item_plat = item.get("platform", DEFAULT_PLATFORM)
            item_handle = item.get("handle")
            if item_plat == cleaned_platform and isinstance(item_handle, str) and item_handle.lower() == cleaned_handle.lower():
                item_uid = item.get("twitter_user_id")
                if isinstance(item_uid, str) and item_uid:
                    uid = item_uid
                    break
    body = {
        "handle": cleaned_handle,
        "op": "remove",
        "chain": cleaned_chain,
        "platform": cleaned_platform,
    }
    if uid:
        body["twitter_user_id"] = uid
    response = session.post(
        USER_OPERATE,
        params={**params(credentials), "chain": cleaned_chain},
        headers=_auth_headers(credentials),
        json=body,
        timeout=8,
        allow_redirects=False,
    )
    _api_data(response, "unfollow")
    return {
        "handle": cleaned_handle,
        "platform": cleaned_platform,
        "platform_name": platform_name(cleaned_platform),
        "chain": cleaned_chain,
        "twitter_user_id": uid,
        "followed": False,
    }


def import_following(session, credentials, handles, *, poll_interval=1.0, timeout=30.0):
    if not isinstance(handles, list) or not handles:
        raise FollowingError("invalid_handles", 400)
    cleaned = list(dict.fromkeys(normalize_handle(item) for item in handles))
    if len(cleaned) > MAX_IMPORT_HANDLES:
        raise FollowingError("too_many_handles", 400)
    response = session.post(
        USER_IMPORT,
        params=params(credentials),
        headers=_auth_headers(credentials),
        json={"handles": cleaned},
        timeout=10,
        allow_redirects=False,
    )
    data = _api_data(response, "import")
    task_id = data.get("task_id") if isinstance(data, dict) else None
    if not isinstance(task_id, str) or not task_id:
        raise FollowingError("import_missing_task_id", 502)

    deadline = time.monotonic() + timeout
    while True:
        status_resp = session.get(
            USER_IMPORT_STATUS,
            params={**params(credentials), "task_id": task_id},
            headers=_auth_headers(credentials),
            timeout=8,
            allow_redirects=False,
        )
        status_data = _api_data(status_resp, "import_status")
        if not isinstance(status_data, dict):
            raise FollowingError("import_status_invalid_response", 502)
        if status_data.get("status") == "done" or status_data.get("reason"):
            return {
                "task_id": task_id,
                "status": status_data.get("status") or "done",
                "success": status_data.get("success") or [],
                "success_users": status_data.get("success_user") or [],
                "fail": status_data.get("fail") or [],
                "reason": status_data.get("reason") or None,
            }
        if time.monotonic() >= deadline:
            raise FollowingError("import_timeout", 504)
        time.sleep(poll_interval)


def set_remark(session, credentials, handle, remark, *, platform=DEFAULT_PLATFORM, color=DEFAULT_COLOR):
    cleaned_handle = normalize_handle(handle)
    cleaned_platform = normalize_platform(platform)
    if not isinstance(remark, str):
        raise FollowingError("invalid_remark", 400)
    cleaned_remark = remark.strip()
    if len(cleaned_remark) > MAX_REMARK_LENGTH:
        raise FollowingError("remark_too_long", 400)
    if not cleaned_remark:
        return delete_remark(session, credentials, cleaned_handle, platform=cleaned_platform)

    cleaned_color = normalize_color(color)
    existing = any(
        isinstance(item, dict)
        and item.get("platform", DEFAULT_PLATFORM) == cleaned_platform
        and isinstance(item.get("handle"), str)
        and item["handle"].lower() == cleaned_handle.lower()
        for item in list_remarks(session, credentials)
    )
    op = "update" if existing else "add"
    body = {
        "op": op,
        "platform": cleaned_platform,
        "handle": cleaned_handle,
        "color": cleaned_color,
        "remark": cleaned_remark,
    }
    response = session.post(
        REMARK_OPERATE,
        params=params(credentials),
        headers=_auth_headers(credentials),
        json=body,
        timeout=8,
        allow_redirects=False,
    )
    _api_data(response, "remark")
    return {
        "handle": cleaned_handle,
        "platform": cleaned_platform,
        "platform_name": platform_name(cleaned_platform),
        "remark": cleaned_remark,
        "color": cleaned_color,
        "op": op,
    }


def delete_remark(session, credentials, handle, *, platform=DEFAULT_PLATFORM):
    cleaned_handle = normalize_handle(handle)
    cleaned_platform = normalize_platform(platform)
    response = session.post(
        REMARK_OPERATE,
        params=params(credentials),
        headers=_auth_headers(credentials),
        json={"op": "delete", "platform": cleaned_platform, "handle": cleaned_handle},
        timeout=8,
        allow_redirects=False,
    )
    _api_data(response, "remark_delete")
    return {
        "handle": cleaned_handle,
        "platform": cleaned_platform,
        "platform_name": platform_name(cleaned_platform),
        "remark": "",
        "op": "delete",
    }


def import_remarks(session, credentials, remarks):
    if not isinstance(remarks, list) or not remarks:
        raise FollowingError("invalid_remarks", 400)
    normalized = []
    for item in remarks:
        if not isinstance(item, dict):
            raise FollowingError("invalid_remarks", 400)
        handle = normalize_handle(item.get("handle"))
        plat = normalize_platform(item.get("platform", DEFAULT_PLATFORM))
        text = item.get("remark")
        if not isinstance(text, str) or not text.strip():
            raise FollowingError("invalid_remark", 400)
        cleaned_text = text.strip()
        if len(cleaned_text) > MAX_REMARK_LENGTH:
            raise FollowingError("remark_too_long", 400)
        color = normalize_color(item.get("color"))
        normalized.append({"platform": plat, "handle": handle, "remark": cleaned_text, "color": color})
    for start in range(0, len(normalized), 100):
        batch = normalized[start:start + 100]
        response = session.post(
            REMARK_IMPORT,
            params=params(credentials),
            headers=_auth_headers(credentials),
            json={"remarks": batch},
            timeout=10,
            allow_redirects=False,
        )
        _api_data(response, "remark_import")
    return {"imported": len(normalized)}


def export_following_backup(session, credentials):
    users = list_following(session, credentials)
    remarks = list_remarks(session, credentials)
    remark_map = {}
    exported_remarks = []
    for item in remarks:
        if not isinstance(item, dict):
            continue
        handle = item.get("handle")
        text = item.get("remark")
        if not isinstance(handle, str) or not handle.strip() or not isinstance(text, str) or not text.strip():
            continue
        plat = normalize_platform(item.get("platform", DEFAULT_PLATFORM))
        color = item.get("color") or DEFAULT_COLOR
        entry = {
            "handle": handle.strip(),
            "platform": plat,
            "platform_name": platform_name(plat),
            "remark": text.strip(),
            "color": color,
        }
        remark_map[(handle.strip().lower(), plat)] = entry
        exported_remarks.append(entry)

    exported_users = []
    for item in users:
        if not isinstance(item, dict):
            continue
        handle = item.get("handle")
        if not isinstance(handle, str) or not handle.strip():
            continue
        plat = normalize_platform(item.get("platform", DEFAULT_PLATFORM))
        entry = {
            "handle": handle.strip(),
            "platform": plat,
            "platform_name": platform_name(plat),
        }
        uid = item.get("twitter_user_id")
        if isinstance(uid, str) and uid:
            entry["twitter_user_id"] = uid
        rmk = remark_map.get((handle.strip().lower(), plat))
        if rmk:
            entry["remark"] = rmk["remark"]
            entry["color"] = rmk["color"]
        exported_users.append(entry)

    return {
        "version": 1,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "users": exported_users,
        "remarks": exported_remarks,
    }


def restore_following_backup(session, credentials, backup, *, chain=DEFAULT_CHAIN,
                             dry_run=False, poll_interval=1.0):
    if not isinstance(backup, dict):
        raise FollowingError("invalid_backup", 400)
    raw_users = backup.get("users")
    raw_remarks = backup.get("remarks")
    if raw_users is None and raw_remarks is None:
        raise FollowingError("invalid_backup", 400)
    if raw_users is not None and not isinstance(raw_users, list):
        raise FollowingError("invalid_backup", 400)
    if raw_remarks is not None and not isinstance(raw_remarks, list):
        raise FollowingError("invalid_backup", 400)
    cleaned_chain = normalize_chain(chain)

    desired_users = []
    seen_users = set()
    desired_remarks = {}
    for item in raw_users or []:
        if not isinstance(item, dict):
            raise FollowingError("invalid_backup", 400)
        handle = normalize_handle(item.get("handle"))
        plat = normalize_platform(item.get("platform", DEFAULT_PLATFORM))
        key = (handle.lower(), plat)
        if key not in seen_users:
            seen_users.add(key)
            uid = item.get("twitter_user_id")
            desired_users.append({
                "handle": handle,
                "platform": plat,
                "platform_name": platform_name(plat),
                "twitter_user_id": uid if isinstance(uid, str) and uid else None,
            })
        if isinstance(item.get("remark"), str) and item["remark"].strip():
            desired_remarks[key] = {
                "handle": handle,
                "platform": plat,
                "remark": item["remark"].strip(),
                "color": normalize_color(item.get("color")),
            }

    for item in raw_remarks or []:
        if not isinstance(item, dict):
            raise FollowingError("invalid_backup", 400)
        handle = normalize_handle(item.get("handle"))
        plat = normalize_platform(item.get("platform", DEFAULT_PLATFORM))
        text = item.get("remark")
        if not isinstance(text, str) or not text.strip():
            continue
        cleaned_text = text.strip()
        if len(cleaned_text) > MAX_REMARK_LENGTH:
            raise FollowingError("remark_too_long", 400)
        desired_remarks[(handle.lower(), plat)] = {
            "handle": handle,
            "platform": plat,
            "remark": cleaned_text,
            "color": normalize_color(item.get("color")),
        }

    live_users = list_following(session, credentials)
    live_user_keys = {
        (item["handle"].strip().lower(), normalize_platform(item.get("platform", DEFAULT_PLATFORM)))
        for item in live_users
        if isinstance(item, dict) and isinstance(item.get("handle"), str) and item["handle"].strip()
    }
    missing_users = [u for u in desired_users if (u["handle"].lower(), u["platform"]) not in live_user_keys]
    skipped_users = len(desired_users) - len(missing_users)

    live_remarks = list_remarks(session, credentials)
    live_remark_map = {
        (item["handle"].strip().lower(), normalize_platform(item.get("platform", DEFAULT_PLATFORM))): (
            (item.get("remark") or "").strip(),
            (item.get("color") or DEFAULT_COLOR).upper(),
        )
        for item in live_remarks
        if isinstance(item, dict) and isinstance(item.get("handle"), str) and item["handle"].strip()
    }
    remarks_to_import = [
        rmk for key, rmk in desired_remarks.items()
        if live_remark_map.get(key) != (rmk["remark"], rmk["color"].upper())
    ]
    skipped_remarks = len(desired_remarks) - len(remarks_to_import)

    if dry_run:
        return {
            "dry_run": True,
            "missing_users": missing_users,
            "skipped_users": skipped_users,
            "remarks_to_import": remarks_to_import,
            "skipped_remarks": skipped_remarks,
        }

    followed = []
    failed_follows = []
    twitter_missing = [u for u in missing_users if u["platform"] == DEFAULT_PLATFORM]
    other_missing = [u for u in missing_users if u["platform"] != DEFAULT_PLATFORM]

    if len(twitter_missing) > 1:
        for start in range(0, len(twitter_missing), MAX_IMPORT_HANDLES):
            batch = twitter_missing[start:start + MAX_IMPORT_HANDLES]
            res = import_following(
                session, credentials, [u["handle"] for u in batch], poll_interval=poll_interval,
            )
            followed.extend(res["success"])
            failed_follows.extend(res["fail"])
    else:
        other_missing = twitter_missing + other_missing

    for item in other_missing:
        try:
            follow_user(
                session, credentials, item["handle"],
                platform=item["platform"], chain=cleaned_chain,
                twitter_user_id=item["twitter_user_id"],
            )
            followed.append(item["handle"])
        except FollowingError as exc:
            if exc.reason == "already_followed":
                skipped_users += 1
            else:
                failed_follows.append({"handle": item["handle"], "platform": item["platform"], "error": exc.reason})

    remarks_imported = 0
    if remarks_to_import:
        remarks_imported = import_remarks(session, credentials, remarks_to_import)["imported"]

    return {
        "dry_run": False,
        "followed": followed,
        "failed_follows": failed_follows,
        "skipped_users": skipped_users,
        "remarks_imported": remarks_imported,
        "skipped_remarks": skipped_remarks,
    }


def _load_live_credentials(path=None):
    store = CredentialFile(path)
    try:
        creds = store.load()
    except RequestError as exc:
        raise SystemExit(f"读取凭据失败：{exc}") from None
    if creds.expires <= time.time():
        raise SystemExit("当前 access_token 已过期。请先启动总线自动续期，或运行 `.venv/bin/gmgn-credentials --refresh`。")
    return creds


def main(argv=None):
    parser = argparse.ArgumentParser(description="管理 GMGN 个人 X 关注列表与备注（增删改查）。")
    parser.add_argument("--file", help="凭据文件，默认取 GMGN_CREDENTIALS_FILE 或 data/gmgn-credentials.json")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出结果")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="查看当前关注列表")
    p_list.add_argument("--details", action="store_true", help="附加昵称、标签与备注信息")

    p_search = sub.add_parser("search", help="搜索 X/社交账号")
    p_search.add_argument("query", help="要搜索的 handle 或关键词")
    p_search.add_argument("--exact", action="store_true", help="精确匹配 handle")
    p_search.add_argument("--limit", type=int, default=20, help="返回条数（1-50，默认 20）")

    p_add = sub.add_parser("add", help="新增关注（支持单个或多个 handle）")
    p_add.add_argument("handles", nargs="+", help="一个或多个 handle（可带 @）")
    p_add.add_argument("--platform", default=DEFAULT_PLATFORM, help="平台编号或名称（如 0/twitter、1/truth_social、2/binance_square、4/instagram）")
    p_add.add_argument("--chain", default=DEFAULT_CHAIN, help="链标识（默认 sol）")
    p_add.add_argument("--remark", help="顺便为单个 handle 设置备注")
    p_add.add_argument("--color", default=DEFAULT_COLOR, help="备注标签颜色（默认 #F8B951）")

    p_rm = sub.add_parser("remove", help="取消关注")
    p_rm.add_argument("handle", help="要取消关注的 handle（可带 @）")
    p_rm.add_argument("--platform", default=DEFAULT_PLATFORM, help="平台编号或名称（默认 0/twitter）")
    p_rm.add_argument("--chain", default=DEFAULT_CHAIN, help="链标识（默认 sol）")

    p_remarks = sub.add_parser("remarks", help="查看全部备注")

    p_remark = sub.add_parser("remark", help="设置、修改或删除某个账号的备注")
    p_remark.add_argument("handle", help="账号 handle（可带 @）")
    p_remark.add_argument("text", nargs="?", default="", help="备注内容（与 --delete 二选一）")
    p_remark.add_argument("--color", default=DEFAULT_COLOR, help="备注颜色（默认 #F8B951）")
    p_remark.add_argument("--platform", default=DEFAULT_PLATFORM, help="平台编号或名称（默认 0/twitter）")
    p_remark.add_argument("--delete", action="store_true", help="删除该账号的备注")

    p_quota = sub.add_parser("quota", help="查看监控配额")
    p_quota.add_argument("--chain", default=DEFAULT_CHAIN, help="链标识（默认 sol）")

    p_export = sub.add_parser("export", help="导出当前关注列表与备注为 JSON 备份")
    p_export.add_argument("-o", "--output", help="输出文件路径（省略则打印到标准输出）")

    p_restore = sub.add_parser("restore", help="从 JSON 备份差异恢复关注列表与备注")
    p_restore.add_argument("input", help="备份 JSON 文件路径（传 - 从标准输入读取）")
    p_restore.add_argument("--dry-run", action="store_true", help="只预览差异，不执行写入")
    p_restore.add_argument("--chain", default=DEFAULT_CHAIN, help="链标识（默认 sol）")

    args = parser.parse_args(argv)
    creds = _load_live_credentials(args.file)

    try:
        with gmgn_session() as session:
            if args.command == "list":
                users = list_following_enriched(session, creds) if args.details else list_following(session, creds)
                result = redact_record({"users": users, "count": len(users)}, creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(f"共关注 {result['count']} 个账号：")
                    for item in result["users"]:
                        plat = platform_name(item.get("platform", 0))
                        line = f"  @{item.get('handle', '')} ({plat})"
                        if item.get("name"):
                            line += f"  {item['name']}"
                        if item.get("remark"):
                            line += f"  [{item['remark']}]"
                        print(line)
            elif args.command == "search":
                users = search_users(session, creds, args.query, exact=args.exact, limit=args.limit)
                result = redact_record({"users": users, "count": len(users)}, creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(f"找到 {result['count']} 个匹配账号：")
                    for item in result["users"]:
                        mark = "已关注" if item.get("followed") else "未关注"
                        plat = platform_name(item.get("platform", 0))
                        print(f"  @{item.get('handle', '')} ({mark}, {plat})  {item.get('name') or ''}")
            elif args.command == "add":
                if len(args.handles) > 1:
                    if args.remark:
                        raise FollowingError("remark_single_handle_only", 400)
                    result = redact_record(import_following(session, creds, args.handles), creds.secrets)
                    if args.json:
                        print(json.dumps(result, ensure_ascii=False, indent=2))
                    else:
                        print(f"批量关注完成：成功 {len(result['success'])}，失败 {len(result['fail'])}")
                        if result["fail"]:
                            print("失败列表：", ", ".join(str(x) for x in result["fail"]))
                else:
                    added = follow_user(
                        session, creds, args.handles[0],
                        platform=args.platform, chain=args.chain,
                    )
                    if args.remark:
                        added["remark_result"] = set_remark(
                            session, creds, added["handle"], args.remark,
                            platform=args.platform, color=args.color,
                        )
                    result = redact_record(added, creds.secrets)
                    if args.json:
                        print(json.dumps(result, ensure_ascii=False, indent=2))
                    else:
                        print(f"已关注 @{result['handle']}（{result['platform_name']}）。")
            elif args.command == "remove":
                removed = unfollow_user(
                    session, creds, args.handle,
                    platform=args.platform, chain=args.chain,
                )
                result = redact_record(removed, creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(f"已取消关注 @{result['handle']}（{result['platform_name']}）。")
            elif args.command == "remarks":
                remarks = list_remarks(session, creds)
                result = redact_record({"remarks": remarks, "count": len(remarks)}, creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(f"共 {result['count']} 条备注：")
                    for item in result["remarks"]:
                        plat = platform_name(item.get("platform", 0))
                        print(f"  @{item.get('handle', '')} ({plat}): {item.get('remark', '')}")
            elif args.command == "remark":
                if args.delete or not args.text.strip():
                    updated = delete_remark(session, creds, args.handle, platform=args.platform)
                else:
                    updated = set_remark(
                        session, creds, args.handle, args.text,
                        platform=args.platform, color=args.color,
                    )
                result = redact_record(updated, creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    if result["op"] == "delete":
                        print(f"已删除 @{result['handle']} 的备注。")
                    else:
                        print(f"已更新 @{result['handle']} 备注：{result['remark']}")
            elif args.command == "quota":
                result = redact_record(get_quota(session, creds, chain=args.chain), creds.secrets)
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print(f"关注配额：已用 {result['usage']} / 上限 {result['limit']}")
            elif args.command == "export":
                backup = redact_record(export_following_backup(session, creds), creds.secrets)
                rendered = json.dumps(backup, ensure_ascii=False, indent=2) + "\n"
                if args.output:
                    out_path = Path(args.output)
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    out_path.write_text(rendered, encoding="utf-8")
                    print(f"已导出 {len(backup['users'])} 个关注账号、{len(backup['remarks'])} 条备注至 {out_path}。")
                else:
                    sys.stdout.write(rendered)
            elif args.command == "restore":
                try:
                    raw_text = sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
                    backup = json.loads(raw_text)
                except (OSError, ValueError) as exc:
                    raise SystemExit(f"读取备份文件失败：{exc}") from None
                result = redact_record(
                    restore_following_backup(
                        session, creds, backup, chain=args.chain, dry_run=args.dry_run,
                    ),
                    creds.secrets,
                )
                if args.json:
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                elif result["dry_run"]:
                    print(
                        f"预演结果：将新增关注 {len(result['missing_users'])} 个（已存在跳过 {result['skipped_users']}），"
                        f"将导入/更新备注 {len(result['remarks_to_import'])} 条（无变化跳过 {result['skipped_remarks']}）。"
                    )
                else:
                    print(
                        f"恢复完成：新增关注 {len(result['followed'])} 个（跳过 {result['skipped_users']}，失败 {len(result['failed_follows'])}），"
                        f"导入备注 {result['remarks_imported']} 条（跳过 {result['skipped_remarks']}）。"
                    )
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, sys.stdout.fileno())
            finally:
                os.close(devnull)
        except (OSError, ValueError, AttributeError):
            pass
        return 0
    except FollowingError as exc:
        raise SystemExit(f"操作失败：{exc.reason}") from None
    except RequestError as exc:
        raise SystemExit(f"请求失败：{exc}") from None
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
