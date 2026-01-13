"""
Tests for parser_v2 (hardened implementation).

This file reuses the v1 test cases but runs them against v2.
The legacy client tests will FAIL because v2 rejects messages
that v1 previously accepted - demonstrating the regression.
"""

import sys
import os

# Add both src and tests directories to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
sys.path.insert(0, os.path.dirname(__file__))

# Replace the parser with v2 before importing test classes
import parser_v2
import test_v1_compat
test_v1_compat.parse_client_hello = parser_v2.parse_client_hello

from fixtures import build_client_hello

# Import all test classes from v1 (they now use v2 parser)
from test_v1_compat import (
    TestV1ModernClients,
    TestV1LegacyClients,
    TestV1InvalidMessages,
)


class TestV2Security:
    """Tests for v2 specific security hardening."""
    
    def test_partial_sni_rejected(self):
        """v2 should reject messages with truncated SNI data."""
        # Build a message with ext_len correct, but ext_data truncated so name is partial
        msg = build_client_hello("example.com", truncate_ext_data=5)  # Truncate to 5 bytes, but name needs more
        result = parser_v2.parse_client_hello(msg)
        
        assert result["accepted"] is False
        assert result["reason"] == "invalid_length"
