SOLUTION REPORT
===============

Root cause
----------
- parser_v2 implemented *global strictness* by rejecting messages whenever
  any client-declared length (total_len, ext_len, name_len) exceeded the
  bytes actually available.
- Legacy devices sometimes declare inflated lengths but still send a
  complete in-band SNI (name_len + name bytes). The strict check caused
  false rejections even though the SNI could be parsed safely.

Fix summary
-----------
- Preserve v2's security guarantees (no out-of-bounds reads; do not trust
  client-declared lengths for performing reads).
- Restore business compatibility narrowly: accept messages that declare
  larger lengths than available only when the available bytes contain a
  *complete* SNI as determined by the in-band `name_len` byte.
- Explicit, minimal changes: clamp reads to available bytes, require the
  in-band `name_len` to be satisfiable from the available data, and
  reject otherwise.

Why this is safe
-----------------
- The parser never reads based on client-declared lengths — reads are
  clamped to actual buffer sizes.
- Acceptance is only allowed when the in-band length (name_len) proves the
  server name is complete; incomplete/malformed SNI values are rejected.
- No global relaxation of validation rules; other malformed conditions are
  still rejected explicitly.

Behavioral notes
----------------
- Modern/conformant messages: accepted (unchanged).
- Legacy messages with truncated extension/total lengths: accepted *only*
  if the in-band SNI is fully present in the provided bytes.
- Messages with truncated or malformed SNI (name bytes missing or
  non-ASCII): rejected.

Files changed
-------------
- Modified: `src/parser_v2.py` (minimal, well-documented fix)
- Added: `tests/test_v2_additional.py` (v2-specific regression & strictness tests)

Tests
-----
- Restores compatibility covered by the existing v1 test-suite when run
  against `parser_v2` (the regression in `test_v2_regression.py` is fixed).
- Adds a focused negative test ensuring truncated SNI is rejected by v2.

If you'd like, I can open a small PR with this change and include a
concise changelog entry and suggested backport notes for the maintenance
branch.