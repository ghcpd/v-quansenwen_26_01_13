"""
Tests for parser_v1 (compatible implementation).

All tests in this file should PASS.
v1 is designed to accept legacy clients with truncated/non-conformant messages.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from parser_v1 import parse_client_hello
from fixtures import (
    build_modern_client_hello,
    build_legacy_truncated_hello,
    build_truncated_payload_hello,
    build_minimal_invalid_message,
)


class TestV1ModernClients:
    """Tests for fully conformant modern clients."""
    
    def test_modern_client_accepted(self):
        """A modern conformant message should be accepted."""
        msg = build_modern_client_hello("api.example.com")
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "api.example.com"
        assert result["reason"] == "ok"
    
    def test_modern_client_short_name(self):
        """A modern client with a short server name."""
        msg = build_modern_client_hello("a.io")
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "a.io"
    
    def test_modern_client_long_name(self):
        """A modern client with a longer server name."""
        msg = build_modern_client_hello("very-long-subdomain.internal.corp.example.com")
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "very-long-subdomain.internal.corp.example.com"


class TestV1LegacyClients:
    """Tests for legacy clients with non-conformant messages."""
    
    def test_legacy_truncated_ext_len_accepted(self):
        """
        Legacy client declares ext_len larger than actual data.
        v1 should accept and extract the server name best-effort.
        """
        # Server name is "device.local" (12 chars), actual ext_data is 13 bytes
        # But we declare ext_len as 50 (much larger)
        msg = build_legacy_truncated_hello("device.local", declared_ext_len=50)
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "device.local"
        assert result["reason"] == "ok"
    
    def test_legacy_slightly_inflated_ext_len(self):
        """
        Legacy client declares ext_len just slightly larger than actual.
        """
        # "sensor.lan" is 10 chars, ext_data is 11 bytes, declare 15
        msg = build_legacy_truncated_hello("sensor.lan", declared_ext_len=15)
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "sensor.lan"
    
    def test_legacy_truncated_total_len_accepted(self):
        """
        Legacy client declares total_len larger than actual payload.
        v1 should clamp and accept.
        """
        msg = build_truncated_payload_hello("gateway.internal", declared_total_len=100)
        result = parse_client_hello(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "gateway.internal"


class TestV1InvalidMessages:
    """Tests for clearly invalid messages that both versions should reject."""
    
    def test_message_too_short(self):
        """Message with insufficient bytes for header."""
        msg = build_minimal_invalid_message()
        result = parse_client_hello(msg)
        
        assert result["accepted"] is False
        assert result["reason"] == "message_too_short"
    
    def test_empty_message(self):
        """Empty message."""
        result = parse_client_hello(b"")
        
        assert result["accepted"] is False
        assert result["reason"] == "message_too_short"
    
    def test_wrong_message_type(self):
        """Message with unsupported type."""
        msg = bytes([0x02, 0x00, 0x05, 0x00, 0x00, 0x02, 0x01, 0x61])
        result = parse_client_hello(msg)
        
        assert result["accepted"] is False
        assert result["reason"] == "unsupported_message_type"
    
    def test_unsupported_extension_type(self):
        """Message with unsupported extension type."""
        # msg_type=0x01, total_len=5, ext_type=0x99 (unsupported), ext_len=2, data
        msg = bytes([0x01, 0x00, 0x05, 0x99, 0x00, 0x02, 0x01, 0x61])
        result = parse_client_hello(msg)
        
        assert result["accepted"] is False
        assert result["reason"] == "unsupported_extension"
