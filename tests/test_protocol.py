import json

import pytest

from gmgn_social_monitor.protocol import CHANNEL, is_heartbeat, is_subscription, redact, tweet_summaries, websocket_url


@pytest.mark.parametrize("frame, expected", [
    ('{"action":"heartbeat"}', True),
    ('42["message",{"channel":"heartbeat"}]', True),
    ('{"channel":"other"}', False),
    ('malformed', False),
    (b'2', False),
])
def test_heartbeat(frame, expected):
    assert is_heartbeat(frame) == expected


def test_tweet_frame_normalization():
    data = {"channel": CHANNEL, "data": [
        None, {"c": {}}, {"u": {"s": "sample"}, "tw": "tweet", "ts": "1700000000123",
                          "c": {"t": "secret-" + "文" * 100}},
    ]}
    frame = "42" + json.dumps(["message", json.dumps(data)])
    assert list(tweet_summaries(frame, 1700000000.5, ["secret"])) == [{
        "handle": "sample", "action": "tweet", "text": "[REDACTED]-" + "文" * 69,
        "timestamp": "2023-11-15T06:13:20.123+08:00", "delay_ms": 377,
    }]


def test_subscription_and_url():
    assert is_subscription(json.dumps({"channel": CHANNEL, "action": "subscribe"}))
    assert not is_subscription(json.dumps({"channel": CHANNEL, "action": "unsubscribe"}))
    assert websocket_url("wss://feed.gmgn.ai/ws")
    assert not websocket_url("wss://gmgn.ai.example/ws")
    assert not websocket_url("wss://gmgn.ai@example.com/ws")


def test_redacts_overlapping_secrets():
    assert redact("token-long token", ["token", "token-long", ""]) == "[REDACTED] [REDACTED]"
