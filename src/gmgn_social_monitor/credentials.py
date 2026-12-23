"""Read, obtain, import and rotate GMGN credentials without exposing their values.

The credentials live in a JSON file private to the service (mode 0600), named by
GMGN_CREDENTIALS_FILE (default data/gmgn-credentials.json). New sessions use GMGN's Hufu
OAuth + DPoP flow: this host generates its own ECDSA P-256 keypair, exchanges a one-time
Telegram login link for a DPoP-bound refresh token, and renews access tokens via
POST https://gmgn-id.rillwallet.com/account/oauth/token. Legacy credential files without
`dpop_jwk` continue to renew via POST https://gmgn.ai/account/account/refresh_access_token.

Whoever holds `<file>.lock` owns the credentials, so processes sharing one file never rotate
the same refresh token in parallel. Credentials saved while another process holds the lock are
staged in `<file>.incoming`, and the lock holder adopts them.
"""
import argparse
import base64
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

ORIGIN = "https://gmgn.ai"
HEADERS = {"Origin": ORIGIN, "Referer": f"{ORIGIN}/follow?chain=sol"}
REFRESH = f"{ORIGIN}/account/account/refresh_access_token"
TG_LOGIN = f"{ORIGIN}/account/account/login/telegram"
HUFU_ORIGIN = "https://gmgn-id.rillwallet.com"
HUFU_TOKEN = f"{HUFU_ORIGIN}/account/oauth/token"
HUFU_TIME = f"{HUFU_ORIGIN}/account/timestamp"
UPGRADE_GRANT = "urn:hufu:params:oauth:grant-type:upgrade"
DEFAULT_CLIENT_ID = "gmgn_web_20261219-2267-1fce171c"
DEFAULT_APP_VER = "20261219-2267-1fce171c"
DEFAULT_CREDENTIALS_FILE = "data/gmgn-credentials.json"
# Pin an explicit TLS profile: the "chrome" alias follows the newest curl_cffi
# release, whose WebSocket handshake is currently rejected by Cloudflare (403).
SESSION_IMPERSONATE = "safari17_0"
FIELDS = ("access_token", "refresh_token", "device_id", "fp_did")
MANAGED_FIELDS = (*FIELDS, "client_id", "dpop_jwk")

HUFU_INVALID_PROOF = -109931
HUFU_REPLAYED = -109933
HUFU_USE_NONCE = -109934
HUFU_IAT_WINDOW = -109935
HUFU_BINDING_REQUIRED = -109936
HUFU_TRANSIENT_CODES = frozenset({
    HUFU_INVALID_PROOF,
    HUFU_REPLAYED,
    HUFU_USE_NONCE,
    HUFU_IAT_WINDOW,
    HUFU_BINDING_REQUIRED,
})
TG_TOKEN_EXPIRED = -101302
TG_OTP_LOCKED = -109907
MFA_RETRY_CODES = frozenset({-102000, -109903, -101021, -20202, -109917})
PERMANENT_REFRESH_ERRORS = frozenset({
    "refresh_token_expired",
    "refresh_http_401",
    "refresh_http_403",
    "upgrade_http_401",
    "upgrade_http_403",
    "credential_invalid_dpop_key",
    "credential_missing_field",
    "credential_invalid_field",
})


def session_impersonate():
    return os.environ.get("GMGN_IMPERSONATE", "").strip() or SESSION_IMPERSONATE


def default_client_id():
    return os.environ.get("GMGN_CLIENT_ID", "").strip() or DEFAULT_CLIENT_ID


def is_permanent_refresh_error(reason):
    return isinstance(reason, str) and reason in PERMANENT_REFRESH_ERRORS


def is_upstream_refresh_code(reason):
    if not isinstance(reason, str):
        return False
    for prefix in ("refresh_code_", "upgrade_code_"):
        if reason.startswith(prefix):
            try:
                code = int(reason.removeprefix(prefix))
            except ValueError:
                return False
            return code not in HUFU_TRANSIENT_CODES
    return False


def refresh_token_expired(credentials, now=None):
    """Return True when a real-epoch refresh_token JWT is already expired."""
    current = time.time() if now is None else now
    try:
        rt_exp = expiry(credentials.refresh_token)
    except RequestError:
        return False
    # Ignore small synthetic timestamps used by offline fixtures.
    if rt_exp < 1_000_000_000:
        return False
    return rt_exp <= current


class RequestError(Exception):
    pass


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    if not isinstance(text, str) or not text or len(text) % 4 == 1:
        raise ValueError("invalid_base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise ValueError("invalid_base64url") from exc
    if b64url_encode(raw) != text:
        raise ValueError("invalid_base64url")
    return raw


def app_version(client_id):
    if isinstance(client_id, str) and client_id.startswith("gmgn_web_"):
        version = client_id.removeprefix("gmgn_web_")
        if version:
            return version
    return DEFAULT_APP_VER


def hufu_query(device_id, fp_did, client_id=None):
    return {
        "device_id": device_id,
        "fp_did": fp_did,
        "from_app": "gmgn",
        "app_ver": app_version(client_id),
        "tz_name": "Asia/Taipei",
        "tz_offset": 28800,
        "app_lang": "en",
        "os": "web",
    }


def _load_ec_private_key(jwk):
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise RequestError("credential_invalid_dpop_key")
    coords = {}
    for field in ("x", "y", "d"):
        value = jwk.get(field)
        try:
            raw = b64url_decode(value)
        except ValueError:
            raise RequestError("credential_invalid_dpop_key") from None
        if len(raw) != 32:
            raise RequestError("credential_invalid_dpop_key")
        coords[field] = int.from_bytes(raw, "big")
    try:
        public_numbers = ec.EllipticCurvePublicNumbers(coords["x"], coords["y"], ec.SECP256R1())
        key = ec.EllipticCurvePrivateNumbers(coords["d"], public_numbers).private_key()
        derived = key.public_key().public_numbers()
    except ValueError:
        raise RequestError("credential_invalid_dpop_key") from None
    if derived.x != coords["x"] or derived.y != coords["y"]:
        raise RequestError("credential_invalid_dpop_key")
    return key


def validate_dpop_jwk(jwk):
    _load_ec_private_key(jwk)
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": jwk["x"],
        "y": jwk["y"],
        "d": jwk["d"],
    }


def generate_dpop_jwk():
    key = ec.generate_private_key(ec.SECP256R1())
    priv = key.private_numbers()
    pub = priv.public_numbers
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(pub.x.to_bytes(32, "big")),
        "y": b64url_encode(pub.y.to_bytes(32, "big")),
        "d": b64url_encode(priv.private_value.to_bytes(32, "big")),
    }


def public_jwk(jwk):
    return {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}


def dpop_thumbprint(jwk):
    canonical = json.dumps(public_jwk(jwk), separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


def sign_dpop(jwk, method, url, *, iat=None):
    key = _load_ec_private_key(jwk)
    htu = url.split("?", 1)[0].split("#", 1)[0]
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": public_jwk(jwk)}
    payload = {
        "jti": b64url_encode(secrets.token_bytes(16)),
        "htm": method.upper(),
        "htu": htu,
        "iat": int(time.time()) if iat is None else int(iat),
    }
    signing_input = (
        f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    der = key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r_val, s_val = utils.decode_dss_signature(der)
    signature = r_val.to_bytes(32, "big") + s_val.to_bytes(32, "big")
    return f"{signing_input}.{b64url_encode(signature)}"


def pkce_pair():
    verifier = b64url_encode(secrets.token_bytes(32))
    challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def response_data(response, operation):
    if response.status_code != 200:
        raise RequestError(f"{operation}_http_{response.status_code}")
    try:
        body = response.json()
        if body["code"] == 0:
            return body["data"]
    except (TypeError, KeyError, ValueError):
        pass
    raise RequestError(f"{operation}_invalid_response")


def expiry(token):
    """Read the unverified JWT expiry for scheduling, without using it as proof of identity."""
    try:
        claims = token.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["exp"]
        if type(value) is int and 0 < value < 253402300800:
            return value
    except (ValueError, TypeError, KeyError, IndexError):
        pass
    raise RequestError("invalid_token_expiry")


@dataclass(frozen=True, repr=False)
class Credentials:
    access_token: str
    refresh_token: str
    device_id: str
    fp_did: str
    client_id: str | None = None
    dpop_jwk: dict | None = None

    @property
    def expires(self):
        return expiry(self.access_token)

    @property
    def secrets(self):
        values = [self.access_token, self.refresh_token, self.device_id, self.fp_did]
        if isinstance(self.dpop_jwk, dict) and isinstance(self.dpop_jwk.get("d"), str):
            values.append(self.dpop_jwk["d"])
        return tuple(values)

    def to_dict(self):
        data = {
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "device_id": self.device_id,
            "fp_did": self.fp_did,
        }
        if self.client_id is not None:
            data["client_id"] = self.client_id
        if self.dpop_jwk is not None:
            data["dpop_jwk"] = dict(self.dpop_jwk)
        return data


def parse(data):
    if not isinstance(data, dict):
        raise RequestError("credential_missing_field")
    values = {}
    for name in FIELDS:
        value = data.get(name)
        if not isinstance(value, str) or not value:
            raise RequestError("credential_missing_field")
        values[name] = value
    client_id = data.get("client_id")
    if client_id is not None:
        if not isinstance(client_id, str) or not client_id:
            raise RequestError("credential_invalid_field")
        values["client_id"] = client_id
    dpop_jwk = data.get("dpop_jwk")
    if dpop_jwk is not None:
        values["dpop_jwk"] = validate_dpop_jwk(dpop_jwk)
    return Credentials(**values)


class CredentialFile:
    def __init__(self, path=None):
        self.path = Path(path or os.environ.get("GMGN_CREDENTIALS_FILE") or DEFAULT_CREDENTIALS_FILE)
        self.incoming = self.path.with_name(self.path.name + ".incoming")

    def _read(self, operation, path=None):
        path = path or self.path
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                raise RequestError("credential_file_not_private")
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            raise RequestError(f"credential_{operation}_failed") from None
        if not isinstance(data, dict):
            raise RequestError(f"credential_{operation}_failed")
        return data

    def _owner(self, fd):
        # When root imports for a service account, keep new files owned like the existing ones.
        if os.geteuid() == 0:
            for reference in (self.path, self.path.parent):
                with suppress(OSError):
                    info = reference.stat()
                    os.fchown(fd, info.st_uid, info.st_gid)
                    return

    def _write(self, path, data, operation):
        try:
            fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
            try:
                self._owner(fd)
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    json.dump(data, file)
                    file.flush()
                    os.fsync(file.fileno())
                os.replace(temp, path)
            except BaseException:
                with suppress(OSError):
                    os.unlink(temp)
                raise
        except OSError:
            raise RequestError(f"credential_{operation}_failed") from None

    @staticmethod
    def _merged(existing, credentials):
        extras = {key: value for key, value in existing.items() if key not in MANAGED_FIELDS}
        return extras | credentials.to_dict()

    def load(self):
        return parse(self._read("load"))

    def save(self, credentials):
        self._write(self.path, self._merged(self._read("save"), credentials), "save")

    def install(self, credentials):
        """Replace the credentials, keeping unrelated keys. The caller holds the lock."""
        try:
            data = self._read("save")
        except RequestError:
            data = {}
        self._write(self.path, self._merged(data, credentials), "save")

    def stage(self, credentials):
        """Hand credentials to the process holding the lock."""
        self._write(self.incoming, credentials.to_dict(), "stage")

    def adopt(self):
        """Install staged credentials, if any. The caller holds the lock."""
        if not self.incoming.exists():
            return None
        try:
            credentials = parse(self._read("import", self.incoming))
        except RequestError:
            with suppress(OSError):
                self.incoming.unlink()
            raise RequestError("credential_import_invalid") from None
        self.install(credentials)
        with suppress(FileNotFoundError):
            self.incoming.unlink()
        return credentials

    def current(self):
        return self.adopt() or self.load()

    @contextmanager
    def lock(self):
        try:
            fd = os.open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            raise RequestError("credential_lock_failed") from None
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RequestError("credential_lock_busy") from None
            self._owner(fd)
            yield
        finally:
            os.close(fd)


def token_value(value):
    if isinstance(value, dict):
        value = value.get("token")
    if isinstance(value, str) and value:
        return value
    raise RequestError("refresh_missing_token")


def _clamp_offset(seconds):
    return max(-300, min(300, int(seconds)))


def hufu_clock_offset(session, body=None):
    now = int(time.time())
    if isinstance(body, dict) and isinstance(body.get("data"), dict):
        server_time = body["data"].get("server_time")
        if type(server_time) is int and server_time > 0:
            return _clamp_offset(server_time - now)
    if not hasattr(session, "get"):
        return 0
    try:
        response = session.get(
            HUFU_TIME,
            headers={"Origin": HUFU_ORIGIN},
            timeout=5,
            allow_redirects=False,
        )
        if response.status_code == 200:
            payload = response.json()
            if isinstance(payload, dict) and payload.get("code") == 0 and isinstance(payload.get("data"), dict):
                ts_ms = payload["data"].get("timestamp")
                if type(ts_ms) is int and ts_ms > 0:
                    return _clamp_offset(ts_ms // 1000 - int(time.time()))
    except Exception:
        pass
    return 0


def hufu_token_request(session, *, device_id, fp_did, client_id, dpop_jwk, form, operation):
    params = hufu_query(device_id, fp_did, client_id)
    body_encoded = urlencode(form)
    clock_offset = 0
    recalibrated = False
    regenerated = False
    while True:
        dpop = sign_dpop(dpop_jwk, "POST", HUFU_TOKEN, iat=int(time.time()) + clock_offset)
        response = session.post(
            HUFU_TOKEN,
            params=params,
            headers={
                "Origin": HUFU_ORIGIN,
                "Content-Type": "application/x-www-form-urlencoded",
                "DPoP": dpop,
            },
            data=body_encoded,
            timeout=8,
            allow_redirects=False,
        )
        try:
            body = response.json()
        except ValueError:
            body = None
        if (
            response.status_code == 200
            and isinstance(body, dict)
            and body.get("code") == 0
            and isinstance(body.get("data"), dict)
        ):
            return body["data"]
        code = body.get("code") if isinstance(body, dict) and type(body.get("code")) is int else None
        if code == HUFU_IAT_WINDOW and not recalibrated:
            recalibrated = True
            clock_offset = hufu_clock_offset(session, body)
            continue
        if code in (HUFU_INVALID_PROOF, HUFU_REPLAYED, HUFU_USE_NONCE) and not regenerated:
            regenerated = True
            continue
        if code is not None:
            raise RequestError(f"{operation}_code_{code}")
        if response.status_code != 200:
            raise RequestError(f"{operation}_http_{response.status_code}")
        raise RequestError(f"{operation}_invalid_response")


def _refresh_legacy(session, credentials):
    response = session.post(
        REFRESH, headers=HEADERS, json={"refresh_token": credentials.refresh_token},
        timeout=8, allow_redirects=False,
    )
    data = response_data(response, "refresh")
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        if data.get("done") is not True:
            raise RequestError("refresh_incomplete")
        data = {**data, **data["data"]}
    if not isinstance(data, dict):
        raise RequestError("refresh_invalid_response")
    access = token_value(data.get("access_token", data.get("token")))
    replacement = data.get("refresh_token")
    updated = replace(credentials, access_token=access, refresh_token=(
        token_value(replacement) if replacement is not None else credentials.refresh_token
    ))
    if updated.expires <= credentials.expires:
        raise RequestError("refresh_expiry_did_not_advance")
    if replacement is not None:
        expiry(updated.refresh_token)
    return updated


def _refresh_dpop(session, credentials, *, on_upgrade=None):
    client_id = credentials.client_id or default_client_id()
    current_rt = credentials.refresh_token
    try:
        data = hufu_token_request(
            session,
            device_id=credentials.device_id,
            fp_did=credentials.fp_did,
            client_id=client_id,
            dpop_jwk=credentials.dpop_jwk,
            form={
                "grant_type": "refresh_token",
                "refresh_token": current_rt,
                "client_id": client_id,
            },
            operation="refresh",
        )
    except RequestError as exc:
        if str(exc) != f"refresh_code_{HUFU_BINDING_REQUIRED}":
            raise
        upgraded = hufu_token_request(
            session,
            device_id=credentials.device_id,
            fp_did=credentials.fp_did,
            client_id=client_id,
            dpop_jwk=credentials.dpop_jwk,
            form={
                "grant_type": UPGRADE_GRANT,
                "refresh_token": current_rt,
                "client_id": client_id,
            },
            operation="upgrade",
        )
        current_rt = token_value(upgraded.get("refresh_token"))
        expiry(current_rt)
        if on_upgrade is not None:
            on_upgrade(replace(credentials, refresh_token=current_rt, client_id=client_id))
        data = hufu_token_request(
            session,
            device_id=credentials.device_id,
            fp_did=credentials.fp_did,
            client_id=client_id,
            dpop_jwk=credentials.dpop_jwk,
            form={
                "grant_type": "refresh_token",
                "refresh_token": current_rt,
                "client_id": client_id,
            },
            operation="refresh",
        )
    access = token_value(data.get("access_token", data.get("token")))
    replacement = data.get("refresh_token")
    new_rt = token_value(replacement) if replacement is not None else current_rt
    updated = replace(
        credentials,
        access_token=access,
        refresh_token=new_rt,
        client_id=client_id,
    )
    if updated.expires <= credentials.expires:
        raise RequestError("refresh_expiry_did_not_advance")
    if new_rt != credentials.refresh_token:
        expiry(updated.refresh_token)
    return updated


def refresh(session, credentials, *, on_upgrade=None):
    if credentials.dpop_jwk is not None:
        return _refresh_dpop(session, credentials, on_upgrade=on_upgrade)
    return _refresh_legacy(session, credentials)


ADOPT_WAIT = 20
PASTE_HINT = "请检查凭据 JSON 内容后重试"
TGLOGIN_HINT = "请打开 GMGN 官网选择 Telegram 登录并跳转至机器人，右键复制登录按钮链接（https://gmgn.ai/tglogin?user_id=...&code=...），不要直接点开。"


def _apply_line_edits(text):
    out = []
    for ch in text:
        if ch in ("\x7f", "\x08"):
            if out:
                out.pop()
        elif ch == "\x15":
            out.clear()
        else:
            out.append(ch)
    return "".join(out)


def _clean_paste(text):
    text = text.replace("\x1b[200~", "").replace("\x1b[201~", "").replace("\x04", "")
    return _apply_line_edits(text).strip()


def _paste_complete(data):
    if b"\x1b[200~" in data:
        end = data.find(b"\x1b[201~")
        if end == -1:
            return False
        return any(stop in data[end + 6:] for stop in b"\r\n\x04")
    return any(stop in data for stop in b"\r\n\x04")


def read_paste(prompt, *, echo=False):
    if not sys.stdin.isatty():
        return sys.stdin.read()
    if echo:
        print(prompt, end="", file=sys.stderr, flush=True)
        return sys.stdin.readline()
    import termios

    # Read without echo and outside canonical mode, which would cut a paste at 4095 bytes.
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    raw = termios.tcgetattr(fd)
    raw[3] &= ~(termios.ECHO | termios.ICANON)
    raw[6][termios.VMIN], raw[6][termios.VTIME] = 1, 0
    data = bytearray()
    try:
        termios.tcsetattr(fd, termios.TCSANOW, raw)
        print(prompt, end="", file=sys.stderr, flush=True)
        while not _paste_complete(data):
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
        print(file=sys.stderr)
    return data.decode("utf-8", "replace")


def parse_tglogin_url(text):
    cleaned = _clean_paste(text)
    if not cleaned:
        raise SystemExit("没有收到登录链接。" + TGLOGIN_HINT)
    parts = urlsplit(cleaned)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in {"gmgn.ai", "www.gmgn.ai"} or parts.path != "/tglogin":
        raise SystemExit("这不是有效的 GMGN Telegram 登录链接。" + TGLOGIN_HINT)
    query = parse_qs(parts.query)
    user_id = (query.get("user_id") or [""])[0].strip()
    code = (query.get("code") or [""])[0].strip()
    if not user_id or not code:
        raise SystemExit("登录链接缺少 user_id 或 code 参数。" + TGLOGIN_HINT)
    return user_id, code


def _default_session():
    from curl_cffi import requests

    return requests.Session(impersonate=session_impersonate(), trust_env=False)


def read_code(prompt):
    if not sys.stdin.isatty():
        return sys.stdin.readline()
    import termios

    with suppress(OSError):
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    print(prompt, end="", file=sys.stderr, flush=True)
    return sys.stdin.readline()


def _normalize_code(text):
    return "".join(ch for ch in _clean_paste(text) if not ch.isspace() and ch != "-")


def _prompt_otp(prompt_input, prompt):
    for _ in range(5):
        otp = _normalize_code(prompt_input(prompt))
        if len(otp) == 6 and otp.isascii() and otp.isdigit():
            return otp
        if not otp:
            raise SystemExit("未输入 2FA 验证码。")
        print("验证码应为 6 位数字，请重新输入。", file=sys.stderr)
    raise SystemExit("2FA 验证码格式错误次数过多。")


def _mfa_step_payload(step_data, prompt_input, *, retry=False):
    session_id = step_data.get("session_id")
    require = step_data.get("require") or []
    inner = step_data.get("data") if isinstance(step_data.get("data"), dict) else {}
    if not isinstance(session_id, str) or not session_id:
        raise SystemExit("登录需要二次验证，但服务端未返回有效的 session_id。")
    if "verify_mfa" in require:
        groups = inner.get("verify_items") or []
        items = groups[0].get("items") if groups and isinstance(groups[0], dict) else []
        types = [item.get("verify_type") for item in items if isinstance(item, dict)]
        if "google" in types:
            prompt = (
                "2FA 验证码错误，请重新输入 6 位验证码后回车："
                if retry
                else "账号开启了 Google 2FA，请输入 6 位验证码后回车："
            )
            otp = _prompt_otp(prompt_input, prompt)
            return {"session_id": session_id, "verify_type": "google", "code": otp}
        if "email" in types:
            return {"session_id": session_id, "verify_type": "email"}
        raise SystemExit(f"账号要求不支持的二次验证方式（{', '.join(t for t in types if t)}）。")
    if "verify_otp" in require or "otp_code" in require:
        prompt = (
            "2FA 验证码错误，请重新输入 6 位验证码后回车："
            if retry
            else "请输入 6 位 Google Authenticator 验证码后回车："
        )
        otp = _prompt_otp(prompt_input, prompt)
        return {"session_id": session_id, "otp_code": otp}
    if "email_code" in require or "verify_email" in require:
        prompt = (
            "邮箱验证码错误，请重新输入后回车："
            if retry
            else "请输入邮箱验证码后回车："
        )
        email_code = _normalize_code(prompt_input(prompt))
        if not email_code:
            raise SystemExit("未输入邮箱验证码。")
        payload = {"session_id": session_id, "verify_type": "email", "email_code": email_code}
        code_id = inner.get("email_code_id") or inner.get("code_id")
        if isinstance(code_id, str) and code_id:
            payload["email_code_id"] = code_id
        return payload
    labels = ", ".join(str(item) for item in require) if require else "unknown"
    raise SystemExit(f"登录需要额外的安全验证（{labels}），当前 CLI 暂不支持。")


def login_with_telegram(session, login_url, *, prompt_input=read_code, client_id=None):
    client_id = client_id or default_client_id()
    user_id, code = parse_tglogin_url(login_url)
    device_id = str(uuid4())
    fp_did = secrets.token_hex(16)
    dpop_jwk = generate_dpop_jwk()
    dpop_jkt = dpop_thumbprint(dpop_jwk)
    verifier, challenge = pkce_pair()

    query = {
        **hufu_query(device_id, fp_did, client_id),
        "tab_id": str(uuid4()),
        "client_id": client_id,
    }
    headers = {"Origin": ORIGIN, "Referer": f"{ORIGIN}/tglogin"}
    payload = {
        "user_id": user_id,
        "code": code,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "dpop_jkt": dpop_jkt,
    }

    data = None
    last_step = None
    for _ in range(8):
        response = session.post(
            TG_LOGIN,
            params=query,
            headers=headers,
            json=payload,
            timeout=10,
            allow_redirects=False,
        )
        try:
            body = response.json()
        except ValueError:
            body = None
        resp_code = body.get("code") if isinstance(body, dict) and type(body.get("code")) is int else None
        if resp_code == TG_TOKEN_EXPIRED:
            raise SystemExit("登录链接已过期或已被使用。" + TGLOGIN_HINT)
        if resp_code == TG_OTP_LOCKED:
            raise SystemExit("2FA 验证失败次数过多，已被临时锁定，请稍后再试。")
        if resp_code in MFA_RETRY_CODES and last_step is not None:
            payload = _mfa_step_payload(last_step, prompt_input, retry=True)
            continue
        if response.status_code != 200 or resp_code != 0 or not isinstance(body.get("data"), dict):
            detail = f"错误码 {resp_code}" if resp_code is not None else f"HTTP {response.status_code}"
            raise SystemExit(f"Telegram 登录失败（{detail}）。")
        step = body["data"]
        if step.get("done") is True:
            data = step.get("data")
            break
        last_step = step
        payload = _mfa_step_payload(step, prompt_input)

    if not isinstance(data, dict):
        raise SystemExit("Telegram 登录未完成或返回格式异常。")

    login_code = data.get("login_code")
    if isinstance(login_code, str) and login_code:
        try:
            exchanged = hufu_token_request(
                session,
                device_id=device_id,
                fp_did=fp_did,
                client_id=client_id,
                dpop_jwk=dpop_jwk,
                form={
                    "grant_type": "authorization_code",
                    "code": login_code,
                    "code_verifier": verifier,
                    "client_id": client_id,
                },
                operation="exchange",
            )
        except RequestError as exc:
            raise SystemExit(f"DPoP 换取令牌失败（{exc}）。请重新获取登录链接再试。") from None
        access = token_value(exchanged.get("access_token"))
        refresh_tok = token_value(exchanged.get("refresh_token"))
        expiry(access)
        expiry(refresh_tok)
        return Credentials(
            access_token=access,
            refresh_token=refresh_tok,
            device_id=device_id,
            fp_did=fp_did,
            client_id=client_id,
            dpop_jwk=dpop_jwk,
        )

    # Legacy fallback if the backend directly returns tokens without Hufu login_code.
    access = token_value(data.get("access_token", data.get("token")))
    refresh_tok = token_value(data.get("refresh_token"))
    expiry(access)
    expiry(refresh_tok)
    return Credentials(
        access_token=access,
        refresh_token=refresh_tok,
        device_id=device_id,
        fp_did=fp_did,
    )


def pasted_credentials(text):
    text = _clean_paste(text)
    if not text:
        raise SystemExit("没有收到内容。" + PASTE_HINT)
    try:
        data = json.loads(text)
    except ValueError:
        raise SystemExit("粘贴的内容不是完整的凭据 JSON。" + PASTE_HINT) from None
    if not isinstance(data, dict):
        raise SystemExit("粘贴的内容不是凭据 JSON。" + PASTE_HINT)
    missing = [name for name in FIELDS if not isinstance(data.get(name), str) or not data[name]]
    if missing:
        raise SystemExit(f"缺少 {'、'.join(missing)}。" + PASTE_HINT)
    try:
        credentials = parse(data)
    except RequestError as exc:
        raise SystemExit(f"凭据字段无效（{exc}）。" + PASTE_HINT) from None
    now = time.time()
    try:
        access = credentials.expires
    except RequestError:
        raise SystemExit("access_token 不是有效的 JWT。" + PASTE_HINT) from None
    with suppress(RequestError):
        if expiry(credentials.refresh_token) <= now:
            raise SystemExit("refresh_token 已过期。请重新登录获取新凭据。")
    return credentials, access <= now


def _save_or_stage(store, credentials):
    if not store.path.parent.exists():
        store.path.parent.mkdir(mode=0o700, parents=True)
    try:
        with store.lock():
            store.install(credentials)
            with suppress(FileNotFoundError):
                store.incoming.unlink()
    except RequestError as exc:
        if str(exc) != "credential_lock_busy":
            raise SystemExit(f"写入失败：{exc}") from None
    else:
        print("已保存。总线启动后会使用这份凭据。")
        return 0
    try:
        store.stage(credentials)
    except RequestError as exc:
        raise SystemExit(f"写入失败：{exc}") from None
    print("总线正在运行，已交给它切换……", file=sys.stderr)
    deadline = time.monotonic() + ADOPT_WAIT
    while store.incoming.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    if store.incoming.exists():
        print(f"{ADOPT_WAIT} 秒内未被接管，已暂存在 {store.incoming}，总线下次读取凭据时使用。请检查总线日志。")
        return 1
    print("总线已换用新凭据并重新订阅。")
    return 0


def _format_remaining(seconds):
    if seconds <= 0:
        return "已过期"
    if seconds >= 86400:
        return f"剩余约 {seconds // 86400} 天 {(seconds % 86400) // 3600} 小时"
    if seconds >= 60:
        return f"剩余约 {seconds // 60} 分钟"
    return f"剩余 {seconds} 秒"


def _lock_busy(store):
    lock_path = store.path.with_name(store.path.name + ".lock")
    if not lock_path.exists():
        return False
    try:
        fd = os.open(lock_path, os.O_RDWR)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _status_command(store):
    busy = _lock_busy(store)
    incoming = store.incoming.exists()
    try:
        info = store.path.stat()
    except OSError:
        print(f"状态：未找到凭据文件（持锁运行中：{'是' if busy else '否'}，待接管导入：{'是' if incoming else '否'}）")
        return 1
    mode_oct = oct(stat.S_IMODE(info.st_mode))[2:].zfill(4)
    try:
        creds = store.load()
    except RequestError as exc:
        print(f"状态：凭据无效（{exc}，权限 {mode_oct}，持锁运行中：{'是' if busy else '否'}）")
        return 1
    now = int(time.time())
    auth_mode = "DPoP" if creds.dpop_jwk else "旧版"
    try:
        access_text = _format_remaining(creds.expires - now)
    except RequestError:
        access_text = "无效"
    try:
        refresh_text = _format_remaining(expiry(creds.refresh_token) - now)
    except RequestError:
        refresh_text = "无效"
    print(
        f"模式：{auth_mode} | 权限：{mode_oct} | "
        f"access_token：{access_text} | refresh_token：{refresh_text} | "
        f"持锁运行中：{'是' if busy else '否'} | 待接管导入：{'是' if incoming else '否'}"
    )
    return 0


def _refresh_command(store):
    try:
        with store.lock():
            current = store.current()
            with _default_session() as session:
                updated = refresh(session, current, on_upgrade=store.save)
            store.save(updated)
    except RequestError as exc:
        raise SystemExit(f"续期失败：{exc}") from None
    mode = "DPoP" if updated.dpop_jwk else "旧版"
    access_min = max(0, int((updated.expires - time.time()) // 60))
    refresh_days = max(0, int((expiry(updated.refresh_token) - time.time()) // 86400))
    print(f"续期成功（{mode}）：access_token 剩余约 {access_min} 分钟，refresh_token 剩余约 {refresh_days} 天。")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="通过 Telegram 一次性登录链接签发服务端 DPoP 凭据，或导入已有凭据 JSON。"
    )
    parser.add_argument("--file", help="凭据文件，默认取 GMGN_CREDENTIALS_FILE 或 data/gmgn-credentials.json")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--import-json", action="store_true", help="从标准输入导入凭据 JSON")
    group.add_argument("--refresh", action="store_true", help="立即测试并写回一次续期（需服务未持锁）")
    group.add_argument("--status", action="store_true", help="查看凭据认证模式、权限与剩余有效期（不打印明文）")
    args = parser.parse_args(argv)
    store = CredentialFile(args.file)
    target = store.path.resolve()
    print(f"凭据文件：{target}", file=sys.stderr)
    if args.status:
        return _status_command(store)
    if args.refresh:
        return _refresh_command(store)
    if args.import_json:
        raw = read_paste("粘贴凭据 JSON 后回车（不回显）：")
        credentials, access_expired = pasted_credentials(raw)
        if access_expired:
            print("access_token 已过期，使用时会先用 refresh_token 续期。", file=sys.stderr)
        return _save_or_stage(store, credentials)
    raw = read_paste("粘贴从 GMGN Telegram 机器人登录按钮右键复制的链接后回车（不要直接点开）：", echo=True)
    cleaned = _clean_paste(raw)
    if cleaned.startswith("{"):
        credentials, access_expired = pasted_credentials(cleaned)
        if access_expired:
            print("access_token 已过期，使用时会先用 refresh_token 续期。", file=sys.stderr)
        return _save_or_stage(store, credentials)
    with _default_session() as session:
        credentials = login_with_telegram(session, cleaned)
    mode = "DPoP 绑定" if credentials.dpop_jwk else "旧版"
    refresh_days = max(0, int((expiry(credentials.refresh_token) - time.time()) // 86400))
    print(f"登录成功（{mode}），refresh_token 有效期约 {refresh_days} 天。", file=sys.stderr)
    return _save_or_stage(store, credentials)


if __name__ == "__main__":
    raise SystemExit(main())
