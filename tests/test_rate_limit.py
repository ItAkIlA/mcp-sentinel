"""Request pacing / rate-limiting for polite scanning of real targets."""

from __future__ import annotations

import time

from mcp_sentinel.engine import build_client
from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.models import Target, Transport


def test_throttle_spaces_requests():
    c = HTTPClient("http://127.0.0.1:1/mcp", min_interval=0.1)
    start = time.monotonic()
    for _ in range(4):  # 4 calls -> 3 enforced gaps of 0.1s
        c._throttle()
    elapsed = time.monotonic() - start
    assert elapsed >= 0.28  # ~0.3s, small tolerance


def test_no_delay_by_default():
    c = HTTPClient("http://127.0.0.1:1/mcp")
    assert c.min_interval == 0.0
    start = time.monotonic()
    for _ in range(50):
        c._throttle()
    assert time.monotonic() - start < 0.05  # effectively instant


def test_build_client_passes_min_interval():
    t = Target(name="x", transport=Transport.HTTP, url="http://127.0.0.1:1/mcp")
    c = build_client(t, min_interval=0.5)
    assert isinstance(c, HTTPClient)
    assert c.min_interval == 0.5


def test_negative_interval_clamped():
    c = HTTPClient("http://127.0.0.1:1/mcp", min_interval=-5)
    assert c.min_interval == 0.0
