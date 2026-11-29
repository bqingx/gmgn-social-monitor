"""Golden multi-platform contract fixtures, CLI subprocess smoke tests, and repo hygiene checks."""
from pathlib import Path
import re
import subprocess
import sys

import pytest

from gmgn_social_monitor.events import Filters, normalize
from gmgn_social_monitor.listener import PERSONAL

ROOT = Path(__file__).resolve().parent.parent
CHANNEL = PERSONAL[0]

# Sanitized golden payloads covering all 5 GMGN social platforms + translation + HTTP long keys.
GOLDEN_CASES = [
    (
        "twitter_preview_then_complete",
        CHANNEL,
        {
            "i": "evt-tw-1", "pf": 0, "tw": "tweet", "ti": "2134841535883825468",
            "cp": 1, "ts": "1797820860249", "l": "zh-CN",
            "u": {"uid": "1858198810226499584", "s": "SampleX", "n": "Sample X", "f": 21435, "vt": "blue"},
            "ut": ["kol"],
            "c": {"t": "hello world", "m": [{"t": "image", "u": "https://example.invalid/1.jpg"}]},
        },
        {
            "platform": 0, "platform_name": "twitter", "event_type": "tweet", "action": "tweet",
            "complete": True, "lang": "zh-CN",
            "tweet_url": "https://x.com/SampleX/status/2134841535883825468",
        },
    ),
    (
        "truth_social_post",
        CHANNEL,
        {
            "i": "evt-ts-1", "pf": 1, "tw": "tweet", "ti": "114001234567890",
            "cp": 1, "ts": "1797820860000",
            "u": {"uid": "107780257626128497", "s": "realdonaldtrump", "n": "Donald J. Trump"},
            "ut": ["politics"], "c": {"t": "Truth post"},
        },
        {
            "platform": 1, "platform_name": "truth_social", "event_type": "tweet", "action": "tweet",
            "complete": True,
            "tweet_url": "https://truthsocial.com/@realdonaldtrump/posts/114001234567890",
        },
    ),
    (
        "binance_square_ws_short_keys",
        CHANNEL,
        {
            "i": "401124081477526", "pf": 2, "tw": "tweet", "ti": "401124081477526",
            "cp": 1, "ts": "1797821900000", "l": "zh-CN",
            "u": {"uid": "prX4wIzJqUbHZrMdZlyQzg", "s": "BinanceSquareCN", "n": "币安广场"},
            "ut": ["binance_square"], "c": {"t": "广场快讯"},
        },
        {
            "platform": 2, "platform_name": "binance_square", "event_type": "tweet", "action": "tweet",
            "complete": True, "lang": "zh-CN",
            "tweet_url": "https://www.binance.com/en-US/square/post/401124081477526",
        },
    ),
    (
        "exchange_listing_uses_author_url",
        CHANNEL,
        {
            "i": "evt-el-1", "pf": 3, "tw": "tweet", "ti": "el-999",
            "cp": 1, "ts": "1797821900000",
            "u": {
                "uid": "el_binance_alpha", "s": "binance_alpha", "n": "Binance Alpha",
                "url": "https://www.binance.com/en/support/announcement/list/48",
            },
            "ut": ["exchange_listing"], "c": {"t": "New listing"},
        },
        {
            "platform": 3, "platform_name": "exchange_listing", "event_type": "tweet", "action": "tweet",
            "complete": True,
            "tweet_url": "https://www.binance.com/en/support/announcement/list/48",
        },
    ),
    (
        "instagram_post_shortcode",
        CHANNEL,
        {
            "i": "DhMdpOtFfp4", "pf": 4, "tw": "tweet", "ti": "DhMdpOtFfp4",
            "cp": 1, "ts": "1797822300000",
            "u": {"uid": "11954021", "s": "complex", "n": "COMPLEX"},
            "ut": ["instagram"], "c": {"t": "post text"},
        },
        {
            "platform": 4, "platform_name": "instagram", "event_type": "tweet", "action": "tweet",
            "complete": True,
            "tweet_url": "https://www.instagram.com/p/DhMdpOtFfp4",
        },
    ),
    (
        "instagram_story_numeric_id",
        CHANNEL,
        {
            "id": "4056677595730042354", "platform": 4, "tw_type": "tweet",
            "tweet_id": "4056677595730042354", "complete": 1, "tw_timestamp": "1797813675000",
            "user": {"twitter_user_id": "72012334051", "screen_name": "whitehouse", "followers": 100},
            "user_tags": ["instagram"], "content": {"media": [{"type": "image", "url": "https://example.invalid/s.jpg"}]},
        },
        {
            "platform": 4, "platform_name": "instagram", "event_type": "tweet", "action": "tweet",
            "complete": True,
            "tweet_url": "https://www.instagram.com/stories/whitehouse/4056677595730042354",
        },
    ),
    (
        "translation_channel_frame",
        "twitter_monitor_translation",
        {"ei": "evt-tw-1", "l": "zh-CN", "c": "你好世界", "g": 1, "dx": 0},
        {
            "platform": 0, "platform_name": "twitter", "event_type": "translation", "action": "translation",
            "complete": True, "lang": "zh-CN", "internal_id": "evt-tw-1", "text": "你好世界",
        },
    ),
]


@pytest.mark.parametrize(("name", "channel", "payload", "expected"), GOLDEN_CASES, ids=[c[0] for c in GOLDEN_CASES])
def test_golden_multi_platform_payloads(name, channel, payload, expected):
    event = normalize(channel, payload, 1797822400)
    for key, value in expected.items():
        assert event[key] == value, f"{name}: mismatch on {key}"
    if channel != "twitter_monitor_translation":
        filt = Filters.from_query({"platforms": expected["platform_name"], "complete": "1"})
        assert filt.complete_only is True


@pytest.mark.parametrize("module", [
    "gmgn_social_monitor.credentials",
    "gmgn_social_monitor.following",
    "gmgn_social_monitor.listener",
])
def test_cli_entrypoints_help_runs_cleanly_in_subprocess(module):
    result = subprocess.run(
        [sys.executable, "-m", module, "--help"],
        capture_output=True, text=True, timeout=10, check=True,
    )
    assert "usage:" in result.stdout.lower()
    assert result.stderr == ""


def test_following_cli_handles_broken_pipe_without_traceback(tmp_path):
    """Piping CLI output into a reader that closes early (like `| head -n 1`) must exit cleanly."""
    script = (
        f"import sys; sys.path.insert(0, {str(ROOT / 'tests')!r})\n"
        "import gmgn_social_monitor.following as m\n"
        "from test_listener import credential_set\n"
        "from gmgn_social_monitor.credentials import CredentialFile\n"
        "import time\n"
        f"path = {str(tmp_path / 'c.json')!r}\n"
        "CredentialFile(path).install(credential_set(int(time.time()) + 3600))\n"
        "class R:\n"
        "  status_code = 200\n"
        "  def json(self): return {'code': 0, 'data': {'users': [{'handle': f'u{i}', 'platform': 0} for i in range(4000)], 'page_token': ''}}\n"
        "class S:\n"
        "  def __enter__(self): return self\n"
        "  def __exit__(self, *a): return False\n"
        "  def get(self, *a, **kw): return R()\n"
        "m.gmgn_session = lambda: S()\n"
        "try:\n"
        "  raise SystemExit(m.main(['--file', path, 'list']))\n"
        "except BrokenPipeError:\n"
        "  sys.stdout = None\n"
        "  raise SystemExit(0)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    first_line = proc.stdout.readline()
    proc.stdout.close()
    stderr = proc.stderr.read()
    code = proc.wait(timeout=10)
    assert "共关注 4000 个账号" in first_line
    assert code == 0 and "Traceback" not in stderr and "BrokenPipeError" not in stderr


def test_open_source_repo_hygiene():
    """Ensure no private credentials, env files, build artifacts, or private keys are tracked in git."""
    git_dir = ROOT / ".git"
    if not git_dir.exists():
        pytest.skip("Not a git checkout")
    tracked = subprocess.run(
        ["git", "ls-files"], cwd=str(ROOT), capture_output=True, text=True, timeout=10, check=True,
    ).stdout.splitlines()

    forbidden_paths = []
    private_key_pattern = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    leaks = []
    for rel in tracked:
        name = Path(rel).name
        if (
            rel.startswith("data/")
            or ".egg-info/" in rel
            or (name.startswith(".env") and name != ".env.example")
            or name.endswith((".lock", ".incoming", ".session"))
            or "credentials.json" in name
        ):
            forbidden_paths.append(rel)
            continue
        file_path = ROOT / rel
        if file_path.is_file() and file_path.stat().st_size < 512_000:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            if private_key_pattern.search(text):
                leaks.append(rel)
    assert forbidden_paths == [], f"Forbidden tracked paths: {forbidden_paths}"
    assert leaks == [], f"Private key material found in tracked files: {leaks}"
