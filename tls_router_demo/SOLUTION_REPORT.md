SOLUTION REPORT

Root cause
- parser_v2 applied strict length validation and immediately rejected messages when client-declared lengths (total_len or ext_len) exceeded the available bytes.
- Legacy embedded clients sometimes sent slightly truncated/incorrect declared lengths while still including a complete SNI; v2 rejected these messages even though they were safe to parse.

Solution
- Clamp declared lengths to available bytes rather than rejecting immediately.
- Only accept a legacy/truncated message if, after clamping, a complete SNI is present (1 byte name_len + name bytes) and the name decodes to ASCII.
- Keep explicit checks for minimum sizes, invalid encodings, and unsupported types; reject clearly malformed or incomplete SNI data.

Security & Compatibility
- Security preserved: no out-of-bounds reads and no trusting of client-declared lengths.
- Compatibility restored: legacy truncated messages that still contain a complete SNI are accepted; malformed/partial SNI remains rejected.

Files changed
- src/parser_v2.py: clamp lengths and explicit SNI completeness checks.
- No changes to parser_v1.py or the test suite.

Tests
- All tests pass locally: 30 passed.

Notes
- The change is minimal and explicit; it intentionally clamps values and performs clear bounds checks rather than reintroducing permissive parsing globally.