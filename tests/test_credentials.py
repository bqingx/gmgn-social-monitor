"""Tests for GMGN DPoP login, OAuth token refresh, import and hand-over."""
import base64
from dataclasses import replace
import hashlib
import io
import json
import os
import pty
import select
import stat
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
import pytest

import gmgn_social_monitor.credentials as credentials_module
from gmgn_social_monitor.credentials import (
    CredentialFile,
    Credentials,
    DEFAULT_CLIENT_ID,
    HUFU_ORIGIN,
    HUFU_TIME,
    HUFU_TOKEN,
    RequestError,
    TG_LOGIN,
    UPGRADE_GRANT,
    b64url_decode,
    dpop_thumbprint,
    generate_dpop_jwk,
    login_with_telegram,
    parse_tglogin_url,
    pasted_credentials,
    pkce_pair,
    refresh,
    sign_dpop,
    validate_dpop_jwk,
)
from test_listener import credential_set, jwt


class Response:
    def __init__(self, body, status=200):
        self.body = body
        self.status_code = status

    def json(self):
        return self.body


class MockSession:
    def __init__(self, post_responses=(), get_responses=()):
        self._post = iter(post_responses)
        self._get = iter(get_responses)
        self.post_calls = []
        self.get_calls = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def post(self, url, **kwargs):
        self.post_calls.append((url, kwargs))
        return next(self._post)

    def get(self, url, **kwargs):
        self.get_calls.append((url, kwargs))
        return next(self._get)


def paste(monkeypatch, value):
    text = value if isinstance(value, str) else json.dumps(value)
    monkeypatch.setattr("sys.stdin", io.StringIO(text + "\n"))


def verify_dpop_jwt(token, expected_htm, expected_htu):
    parts = token.split(".")
    assert len(parts) == 3
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    sig = b64url_decode(parts[2])
    assert len(sig) == 64
    assert header["typ"] == "dpop+jwt" and header["alg"] == "ES256"
    jwk = header["jwk"]
    assert set(jwk) == {"kty", "crv", "x", "y"}
    assert payload["htm"] == expected_htm and payload["htu"] == expected_htu
    assert isinstance(payload["jti"], str) and payload["jti"]
    assert isinstance(payload["iat"], int)
    pub = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64url_decode(jwk["x"]), "big"),
        int.from_bytes(b64url_decode(jwk["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub.verify(der, f"{parts[0]}.{parts[1]}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return header, payload


LIVE = credential_set(int(time.time()) + 3600)


def live():
    return LIVE


def dpop_credentials(expires=100):
    jwk = generate_dpop_jwk()
    return Credentials(
        jwt(expires),
        jwt(expires + 86400),
        "device-uuid-1",
        "fp-did-1",
        client_id=DEFAULT_CLIENT_ID,
        dpop_jwk=jwk,
    )


def test_dpop_key_generation_validation_thumbprint_and_signature():
    jwk = generate_dpop_jwk()
    assert validate_dpop_jwk(jwk) == jwk
    thumb = dpop_thumbprint(jwk)
    expected = base64.urlsafe_b64encode(
        hashlib.sha256(
            json.dumps(
                {"crv": "P-256", "kty": "EC", "x": jwk["x"], "y": jwk["y"]},
                separators=(",", ":"),
            ).encode()
        ).digest()
    ).rstrip(b"=").decode("ascii")
    assert thumb == expected

    proof = sign_dpop(jwk, "post", f"{HUFU_TOKEN}?device_id=abc#frag", iat=1700000000)
    header, payload = verify_dpop_jwt(proof, "POST", HUFU_TOKEN)
    assert payload["iat"] == 1700000000
    assert dpop_thumbprint(header["jwk"]) == thumb

    # Mismatched private scalar d must be rejected.
    other = generate_dpop_jwk()
    with pytest.raises(RequestError, match="^credential_invalid_dpop_key$"):
        validate_dpop_jwk({**jwk, "d": other["d"]})
    with pytest.raises(RequestError, match="^credential_invalid_dpop_key$"):
        validate_dpop_jwk({"kty": "RSA"})


def test_pkce_pair_matches_s256():
    verifier, challenge = pkce_pair()
    assert len(b64url_decode(verifier)) == 32
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    assert challenge == expected


def test_dpop_refresh_signs_proof_and_updates_tokens():
    creds = dpop_credentials(100)
    new_at = jwt(1900)
    new_rt = jwt(50000)
    session = MockSession(post_responses=[
        Response({"code": 0, "data": {"access_token": new_at, "refresh_token": new_rt, "expires_in": 1800}}),
    ])
    updated = refresh(session, creds)
    assert updated.access_token == new_at
    assert updated.refresh_token == new_rt
    assert updated.dpop_jwk == creds.dpop_jwk
    assert updated.client_id == DEFAULT_CLIENT_ID

    ((url, kwargs),) = session.post_calls
    assert url == HUFU_TOKEN
    assert kwargs["headers"]["Origin"] == HUFU_ORIGIN
    assert kwargs["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert not kwargs["allow_redirects"]
    assert "client_id" not in kwargs["params"]
    assert kwargs["params"]["device_id"] == creds.device_id
    assert kwargs["params"]["fp_did"] == creds.fp_did
    verify_dpop_jwt(kwargs["headers"]["DPoP"], "POST", HUFU_TOKEN)
    form = parse_qs(kwargs["data"])
    assert form == {
        "grant_type": ["refresh_token"],
        "refresh_token": [creds.refresh_token],
        "client_id": [DEFAULT_CLIENT_ID],
    }


def test_dpop_refresh_recalibrates_clock_and_retries_invalid_proof():
    creds = dpop_credentials(100)
    new_at = jwt(1900)
    server_ts = int(time.time()) + 120
    session = MockSession(
        post_responses=[
            Response({"code": -109935, "data": {"server_time": server_ts}}, status=400),
            Response({"code": -109931, "data": None}, status=400),
            Response({"code": 0, "data": {"access_token": new_at, "expires_in": 1800}}),
        ],
    )
    updated = refresh(session, creds)
    assert updated.access_token == new_at
    assert len(session.post_calls) == 3
    _, p1 = verify_dpop_jwt(session.post_calls[0][1]["headers"]["DPoP"], "POST", HUFU_TOKEN)
    _, p2 = verify_dpop_jwt(session.post_calls[1][1]["headers"]["DPoP"], "POST", HUFU_TOKEN)
    _, p3 = verify_dpop_jwt(session.post_calls[2][1]["headers"]["DPoP"], "POST", HUFU_TOKEN)
    assert p2["iat"] - p1["iat"] >= 115
    assert p3["jti"] != p2["jti"]


def test_dpop_refresh_fetches_timestamp_when_server_time_absent():
    creds = dpop_credentials(100)
    new_at = jwt(1900)
    server_ms = (int(time.time()) - 90) * 1000
    session = MockSession(
        post_responses=[
            Response({"code": -109935, "data": None}, status=400),
            Response({"code": 0, "data": {"access_token": new_at, "expires_in": 1800}}),
        ],
        get_responses=[
            Response({"code": 0, "data": {"timestamp": server_ms}}),
        ],
    )
    updated = refresh(session, creds)
    assert updated.access_token == new_at
    assert session.get_calls[0][0] == HUFU_TIME
    _, p1 = verify_dpop_jwt(session.post_calls[0][1]["headers"]["DPoP"], "POST", HUFU_TOKEN)
    _, p2 = verify_dpop_jwt(session.post_calls[1][1]["headers"]["DPoP"], "POST", HUFU_TOKEN)
    assert p1["iat"] - p2["iat"] >= 85


def test_dpop_refresh_auto_upgrades_on_binding_required():
    creds = dpop_credentials(100)
    upgraded_rt = jwt(99000)
    new_at = jwt(1900)
    session = MockSession(post_responses=[
        Response({"code": -109936, "data": None}, status=400),
        Response({"code": 0, "data": {"refresh_token": upgraded_rt}}),
        Response({"code": 0, "data": {"access_token": new_at, "expires_in": 1800}}),
    ])
    updated = refresh(session, creds)
    assert updated.access_token == new_at
    assert updated.refresh_token == upgraded_rt
    forms = [parse_qs(call[1]["data"]) for call in session.post_calls]
    assert forms[0]["grant_type"] == ["refresh_token"]
    assert forms[1]["grant_type"] == [UPGRADE_GRANT]
    assert forms[1]["refresh_token"] == [creds.refresh_token]
    assert forms[2]["grant_type"] == ["refresh_token"]
    assert forms[2]["refresh_token"] == [upgraded_rt]


def test_parse_tglogin_url_validation():
    assert parse_tglogin_url(
        "\x1b[200~https://gmgn.ai/tglogin?user_id=uid-1&code=code-1&id=abc\x1b[201~\n"
    ) == ("uid-1", "code-1")
    for bad, msg in [
        ("", "没有收到登录链接"),
        ("http://gmgn.ai/tglogin?user_id=1&code=2", "不是有效的"),
        ("https://evil.example/tglogin?user_id=1&code=2", "不是有效的"),
        ("https://gmgn.ai/follow?user_id=1&code=2", "不是有效的"),
        ("https://gmgn.ai/tglogin?user_id=1", "缺少 user_id 或 code"),
    ]:
        with pytest.raises(SystemExit, match=msg):
            parse_tglogin_url(bad)


def test_login_with_telegram_completes_pkce_dpop_exchange():
    now = int(time.time())
    at, rt = jwt(now + 1800), jwt(now + 30 * 86400)
    session = MockSession(post_responses=[
        Response({"code": 0, "data": {"done": True, "data": {"login_code": "lc-123"}}}),
        Response({"code": 0, "data": {"access_token": at, "refresh_token": rt, "expires_in": 1800}}),
    ])
    creds = login_with_telegram(session, "https://gmgn.ai/tglogin?user_id=u-42&code=tg-code-9")
    assert creds.access_token == at
    assert creds.refresh_token == rt
    assert creds.client_id == DEFAULT_CLIENT_ID
    assert creds.dpop_jwk is not None and creds.dpop_jwk["d"] in creds.secrets

    (login_url, login_kw), (token_url, token_kw) = session.post_calls
    assert login_url == TG_LOGIN
    assert token_url == HUFU_TOKEN
    login_body = login_kw["json"]
    assert login_body["user_id"] == "u-42" and login_body["code"] == "tg-code-9"
    assert login_body["code_challenge_method"] == "S256"
    assert login_body["dpop_jkt"] == dpop_thumbprint(creds.dpop_jwk)

    form = parse_qs(token_kw["data"])
    assert form["grant_type"] == ["authorization_code"]
    assert form["code"] == ["lc-123"]
    assert form["client_id"] == [DEFAULT_CLIENT_ID]
    verifier = form["code_verifier"][0]
    expected_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")
    assert login_body["code_challenge"] == expected_challenge
    verify_dpop_jwt(token_kw["headers"]["DPoP"], "POST", HUFU_TOKEN)


def test_login_with_telegram_supports_google_2fa_step_and_reports_expired_link():
    now = int(time.time())
    at, rt = jwt(now + 1800), jwt(now + 86400)
    session = MockSession(post_responses=[
        Response({"code": 0, "data": {
            "done": False,
            "session_id": "sess-1",
            "require": ["verify_mfa"],
            "data": {"verify_items": [{"items": [{"verify_type": "google"}]}]},
        }}),
        Response({"code": -109917, "message": "verify code error", "data": None}, status=400),
        Response({"code": 0, "data": {"done": True, "data": {"login_code": "lc-mfa"}}}),
        Response({"code": 0, "data": {"access_token": at, "refresh_token": rt, "expires_in": 1800}}),
    ])
    inputs = iter(["bad", "111 111", "654 321"])
    prompts = []
    creds = login_with_telegram(
        session,
        "https://gmgn.ai/tglogin?user_id=u-1&code=c-1",
        prompt_input=lambda p: (prompts.append(p), next(inputs))[1],
    )
    assert creds.access_token == at and len(prompts) == 3
    assert "重新输入" in prompts[2]
    assert session.post_calls[1][1]["json"] == {
        "session_id": "sess-1", "verify_type": "google", "code": "111111",
    }
    assert session.post_calls[2][1]["json"] == {
        "session_id": "sess-1", "verify_type": "google", "code": "654321",
    }

    expired_session = MockSession(post_responses=[
        Response({"code": -101302, "message": "third token expired", "data": None}, status=401),
    ])
    with pytest.raises(SystemExit, match="登录链接已过期"):
        login_with_telegram(expired_session, "https://gmgn.ai/tglogin?user_id=u-1&code=old")


def test_credential_file_switches_cleanly_between_dpop_and_legacy(tmp_path):
    path = tmp_path / "gmgn.json"
    store = CredentialFile(path)
    dpop_creds = dpop_credentials(int(time.time()) + 3600)
    path.write_text(json.dumps({"note": "kept"}))
    path.chmod(0o600)
    store.install(dpop_creds)
    assert store.load() == dpop_creds
    assert json.loads(path.read_text())["note"] == "kept"

    # Installing legacy credentials removes stale dpop_jwk and client_id while keeping unrelated keys.
    store.install(live())
    raw = json.loads(path.read_text())
    assert store.load() == live()
    assert raw["note"] == "kept"
    assert "dpop_jwk" not in raw and "client_id" not in raw


def test_pasted_credentials_explain_each_problem():
    good = live().to_dict()
    assert pasted_credentials("\x1b[200~" + json.dumps(good) + "\x1b[201~\n") == (live(), False)
    dpop_good = dpop_credentials(int(time.time()) + 3600)
    assert pasted_credentials(json.dumps(dpop_good.to_dict())) == (dpop_good, False)
    expired_access = {**good, "access_token": jwt(int(time.time()) - 10)}
    assert pasted_credentials(json.dumps(expired_access))[1] is True
    cases = [
        ("", "没有收到内容"),
        ('{"access_token": "trunc', "不是完整的凭据 JSON"),
        ("[]", "不是凭据 JSON"),
        (json.dumps({**good, "fp_did": "", "device_id": None}), "缺少 device_id、fp_did"),
        (json.dumps({**good, "access_token": "opaque"}), "access_token 不是有效的 JWT"),
        (json.dumps({**good, "refresh_token": jwt(int(time.time()) - 10)}), "refresh_token 已过期"),
        (json.dumps({**good, "dpop_jwk": {"kty": "RSA"}}), "凭据字段无效"),
    ]
    for text, message in cases:
        with pytest.raises(SystemExit, match=message):
            pasted_credentials(text)


def test_import_without_a_running_service_writes_a_private_file(tmp_path, monkeypatch, capsys):
    path = tmp_path / "state" / "gmgn.json"
    paste(monkeypatch, live().to_dict())
    assert credentials_module.main(["--file", str(path)]) == 0
    assert CredentialFile(path).load() == live()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    output = capsys.readouterr()
    assert "已保存" in output.out and str(path) in output.err
    assert live().access_token not in output.out + output.err


def test_cli_telegram_login_and_refresh_command_redact_secrets(tmp_path, monkeypatch, capsys):
    path = tmp_path / "gmgn.json"
    now = int(time.time())
    at1, rt1 = jwt(now + 1800), jwt(now + 30 * 86400)
    at2 = jwt(now + 3600)

    login_sess = MockSession(post_responses=[
        Response({"code": 0, "data": {"done": True, "data": {"login_code": "lc-cli"}}}),
        Response({"code": 0, "data": {"access_token": at1, "refresh_token": rt1, "expires_in": 1800}}),
    ])
    monkeypatch.setattr(credentials_module, "_default_session", lambda: login_sess)
    paste(monkeypatch, "https://gmgn.ai/tglogin?user_id=u-9&code=c-9")
    assert credentials_module.main(["--file", str(path)]) == 0
    saved = CredentialFile(path).load()
    assert saved.access_token == at1 and saved.dpop_jwk is not None
    out = capsys.readouterr()
    assert "登录成功（DPoP 绑定）" in out.err and "已保存" in out.out
    for secret in saved.secrets:
        assert secret not in out.out + out.err

    refresh_sess = MockSession(post_responses=[
        Response({"code": 0, "data": {"access_token": at2, "expires_in": 1800}}),
    ])
    monkeypatch.setattr(credentials_module, "_default_session", lambda: refresh_sess)
    assert credentials_module.main(["--file", str(path), "--refresh"]) == 0
    assert CredentialFile(path).load().access_token == at2
    out2 = capsys.readouterr()
    assert "续期成功（DPoP）" in out2.out
    for secret in CredentialFile(path).load().secrets:
        assert secret not in out2.out + out2.err


def test_import_during_a_run_is_adopted_by_the_lock_holder(tmp_path, monkeypatch, capsys):
    path = tmp_path / "gmgn.json"
    store = CredentialFile(path)
    old = credential_set(int(time.time()) + 60)
    path.write_text(json.dumps({**old.to_dict(), "note": "kept"}))
    path.chmod(0o600)
    paste(monkeypatch, live().to_dict())
    with store.lock():
        def holder():
            while store.adopt() is None:
                time.sleep(0.05)
        thread = threading.Thread(target=holder)
        thread.start()
        assert credentials_module.main(["--file", str(path)]) == 0
        thread.join()
    assert store.load() == live()
    assert json.loads(path.read_text())["note"] == "kept"
    assert not store.incoming.exists()
    assert "已换用新凭据" in capsys.readouterr().out


def test_import_reports_a_holder_that_does_not_adopt(tmp_path, monkeypatch, capsys):
    path = tmp_path / "gmgn.json"
    monkeypatch.setattr(credentials_module, "ADOPT_WAIT", 0.3)
    paste(monkeypatch, live().to_dict())
    with CredentialFile(path).lock():
        assert credentials_module.main(["--file", str(path)]) == 1
    assert "未被接管" in capsys.readouterr().out
    staged = CredentialFile(path)
    assert stat.S_IMODE(staged.incoming.stat().st_mode) == 0o600
    assert staged.current() == live() and not staged.incoming.exists()


def test_adopt_discards_an_invalid_staged_file(tmp_path):
    store = CredentialFile(tmp_path / "gmgn.json")
    assert store.adopt() is None
    store.incoming.write_text("{}")
    store.incoming.chmod(0o600)
    with pytest.raises(RequestError, match="^credential_import_invalid$"):
        store.adopt()
    assert not store.incoming.exists() and not store.path.exists()


def test_paste_cleaning_handles_backspace_ctrl_u_and_multiline_bracketed_paste():
    assert credentials_module._clean_paste("ab\x7fc") == "ac"
    assert credentials_module._clean_paste("wrong\x15right") == "right"
    assert not credentials_module._paste_complete(b"\x1b[200~{\n  \"a\": 1\n}")
    assert not credentials_module._paste_complete(b"\x1b[200~{\n  \"a\": 1\n}\x1b[201~")
    assert credentials_module._paste_complete(b"\x1b[200~{\n  \"a\": 1\n}\x1b[201~\r")
    assert credentials_module._paste_complete(b"https://gmgn.ai/tglogin?user_id=1&code=2\n")


def test_status_command_reports_mode_lock_and_redacts_secrets(tmp_path, capsys):
    path = tmp_path / "gmgn.json"
    assert credentials_module.main(["--file", str(path), "--status"]) == 1
    assert "未找到凭据文件" in capsys.readouterr().out

    creds = dpop_credentials(int(time.time()) + 1800)
    store = CredentialFile(path)
    store.install(creds)
    assert credentials_module.main(["--file", str(path), "--status"]) == 0
    out = capsys.readouterr()
    assert "模式：DPoP" in out.out and "权限：0600" in out.out and "持锁运行中：否" in out.out
    for secret in creds.secrets:
        assert secret not in out.out + out.err

    with store.lock():
        assert credentials_module.main(["--file", str(path), "--status"]) == 0
    assert "持锁运行中：是" in capsys.readouterr().out


def test_login_with_telegram_supports_email_mfa_flow():
    now = int(time.time())
    at, rt = jwt(now + 1800), jwt(now + 86400)
    session = MockSession(post_responses=[
        Response({"code": 0, "data": {
            "done": False,
            "session_id": "sess-e",
            "require": ["verify_mfa"],
            "data": {"verify_items": [{"items": [{"verify_type": "email"}]}]},
        }}),
        Response({"code": 0, "data": {
            "done": False,
            "session_id": "sess-e",
            "require": ["email_code"],
            "data": {"email_code_id": "cid-7"},
        }}),
        Response({"code": 0, "data": {"done": True, "data": {"login_code": "lc-email"}}}),
        Response({"code": 0, "data": {"access_token": at, "refresh_token": rt, "expires_in": 1800}}),
    ])
    creds = login_with_telegram(
        session,
        "https://gmgn.ai/tglogin?user_id=u-e&code=c-e",
        prompt_input=lambda _: "888-999",
    )
    assert creds.access_token == at
    assert session.post_calls[1][1]["json"] == {"session_id": "sess-e", "verify_type": "email"}
    assert session.post_calls[2][1]["json"] == {
        "session_id": "sess-e",
        "verify_type": "email",
        "email_code": "888999",
        "email_code_id": "cid-7",
    }


def _run_in_pty(code, text_to_send):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=slave, stdout=slave, stderr=slave, close_fds=True,
    )
    os.close(slave)
    output = bytearray()
    try:
        # Wait briefly for prompt before writing so tcflush in read_code does not discard input.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and b":" not in output and "：".encode("utf-8") not in output:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
        os.write(master, (text_to_send + "\n").encode("utf-8"))
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
            elif proc.poll() is not None:
                break
        proc.wait(timeout=5)
    finally:
        os.close(master)
    assert proc.returncode == 0
    return output.decode("utf-8", "replace")


def test_pty_echo_enabled_for_link_and_code_but_disabled_for_json_import():
    link = "https://gmgn.ai/tglogin?user_id=u1&code=c1"
    out_link = _run_in_pty(
        "import gmgn_social_monitor.credentials as c; "
        "val = c.read_paste('LINK:', echo=True).strip(); "
        "assert val == 'https://gmgn.ai/tglogin?user_id=u1&code=c1'",
        link,
    )
    assert link in out_link

    out_code = _run_in_pty(
        "import gmgn_social_monitor.credentials as c; "
        "val = c.read_code('OTP:').strip(); "
        "assert val == '123456'",
        "123456",
    )
    assert "123456" in out_code

    secret_json = '{"access_token":"secret-tok"}'
    out_json = _run_in_pty(
        "import gmgn_social_monitor.credentials as c; "
        "val = c.read_paste('JSON:', echo=False).strip(); "
        "assert val == '{\"access_token\":\"secret-tok\"}'",
        secret_json,
    )
    assert "secret-tok" not in out_json


def test_dpop_upgrade_persists_new_refresh_token_before_second_exchange(tmp_path):
    creds = dpop_credentials(100)
    upgraded_rt = jwt(99000)
    store = CredentialFile(tmp_path / "creds.json")
    store.install(creds)

    session = MockSession(post_responses=[
        Response({"code": -109936, "data": None}, status=400),
        Response({"code": 0, "data": {"refresh_token": upgraded_rt}}),
        Response({"code": 500, "message": "temporary failure"}, status=503),
    ])
    with pytest.raises(RequestError, match="^refresh_code_500$"):
        refresh(session, creds, on_upgrade=store.save)
    # Upgraded refresh_token was already persisted before the second call failed.
    assert store.load().refresh_token == upgraded_rt


def test_env_overrides_and_permanent_refresh_error_classification(monkeypatch):
    assert credentials_module.session_impersonate() == credentials_module.SESSION_IMPERSONATE
    assert credentials_module.default_client_id() == credentials_module.DEFAULT_CLIENT_ID
    monkeypatch.setenv("GMGN_IMPERSONATE", "chrome131")
    monkeypatch.setenv("GMGN_CLIENT_ID", "gmgn_web_20270101-1-abc")
    assert credentials_module.session_impersonate() == "chrome131"
    assert credentials_module.default_client_id() == "gmgn_web_20270101-1-abc"

    assert credentials_module.is_permanent_refresh_error("refresh_http_401")
    assert credentials_module.is_permanent_refresh_error("refresh_token_expired")
    assert not credentials_module.is_permanent_refresh_error("refresh_http_502")
    assert credentials_module.is_upstream_refresh_code("refresh_code_-109999")
    assert not credentials_module.is_upstream_refresh_code("refresh_code_-109935")

    now = int(time.time())
    expired_real = replace(credential_set(now - 600), refresh_token=jwt(now - 10))
    valid_real = replace(credential_set(now + 600), refresh_token=jwt(now + 3600))
    synthetic = credential_set(100)
    assert credentials_module.refresh_token_expired(expired_real, now=now) is True
    assert credentials_module.refresh_token_expired(valid_real, now=now) is False
    assert credentials_module.refresh_token_expired(synthetic, now=now) is False
