"""
Shared test cases that run against both parser implementations.

These tests verify behaviors that should be identical across both versions.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import pytest
from parser_v1 import parse_client_hello as parse_v1
from parser_v2 import parse_client_hello as parse_v2
from fixtures import build_modern_client_hello, build_minimal_invalid_message


class TestSharedBehaviors:
    """Tests for behaviors that should be consistent across both versions."""
    
    @pytest.mark.parametrize("parser", [parse_v1, parse_v2])
    def test_modern_conformant_message_accepted(self, parser):
        """Both parsers should accept fully conformant modern messages."""
        msg = build_modern_client_hello("www.example.com")
        result = parser(msg)
        
        assert result["accepted"] is True
        assert result["server_name"] == "www.example.com"
        assert result["reason"] == "ok"
    
    @pytest.mark.parametrize("parser", [parse_v1, parse_v2])
    def test_empty_message_rejected(self, parser):
        """Both parsers should reject empty messages."""
        result = parser(b"")
        
        assert result["accepted"] is False
        assert result["reason"] == "message_too_short"
    
    @pytest.mark.parametrize("parser", [parse_v1, parse_v2])
    def test_minimal_invalid_rejected(self, parser):
        """Both parsers should reject messages too short for headers."""
        msg = build_minimal_invalid_message()
        result = parser(msg)
        
        assert result["accepted"] is False
    
    @pytest.mark.parametrize("parser", [parse_v1, parse_v2])
    def test_wrong_message_type_rejected(self, parser):
        """Both parsers should reject unsupported message types."""
        # msg_type = 0xFF (invalid)
        msg = bytes([0xFF, 0x00, 0x05, 0x00, 0x00, 0x02, 0x01, 0x61])
        result = parser(msg)
        
        assert result["accepted"] is False
        assert result["reason"] == "unsupported_message_type"
    
    @pytest.mark.parametrize("parser", [parse_v1, parse_v2])
    def test_various_valid_server_names(self, parser):
        """Both parsers should handle various valid server names."""
        test_names = [
            "localhost",
            "example.com",
            "sub.domain.example.org",
            "api-v2.service.internal",
            "123.456.789.example.net",
        ]
        
        for name in test_names:
            msg = build_modern_client_hello(name)
            result = parser(msg)
            
            assert result["accepted"] is True, f"Failed for name: {name}"
            assert result["server_name"] == name, f"Wrong name for: {name}"
