"""
Additional focused tests for parser_v2 behavior (regression + strictness).
These tests are intentionally v2-specific and must not be applied to v1.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from parser_v2 import parse_client_hello
from fixtures import (
    build_legacy_truncated_hello,
    build_client_hello,
)


def test_v2_accepts_legacy_truncated_ext_len_when_name_complete():
    """v2 should accept messages that declare ext_len > actual provided
    bytes as long as the in-band name_len + name bytes are fully present.
    """
    msg = build_legacy_truncated_hello("device.local", declared_ext_len=50)
    result = parse_client_hello(msg)

    assert result["accepted"] is True
    assert result["server_name"] == "device.local"
    assert result["reason"] == "ok"


def test_v2_rejects_when_name_bytes_are_truncated():
    """v2 must reject messages where the SNI's name_len declares more
    bytes than are actually present (prevent silent truncation).
    """
    # Build a message where name_len byte indicates a 12-byte name but only
    # 4 name bytes are present (truncate ext_data to 1 + 4 = 5 bytes).
    msg = build_client_hello("device.local", truncate_ext_data=5)
    result = parse_client_hello(msg)

    assert result["accepted"] is False
    assert result["reason"] == "invalid_length"