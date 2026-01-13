ROOT CAUSE

parser_v2 introduced strict "reject on declared length > available" checks for the total payload and extension lengths. That caused otherwise-safe legacy ClientHello messages (which over-declare lengths but still contain a complete SNI name) to be rejected.

SOLUTION

I preserved the hardened behavior that never reads past the provided buffer, but relaxed the strict reject-on-declared-length checks for the outer lengths. Concretely:

- Clamp the declared `total_len` to the actual available payload bytes and proceed only if the clamped payload has the required headers.
- Clamp the declared `ext_len` to the actual available extension bytes and proceed only if the clamped extension contains the name length byte.
- Keep strict validation for the SNI `name_len`: if the declared name length exceeds the actually available name bytes, the message is rejected. This ensures we only accept messages when a full server name can be safely parsed.

This change restores compatibility with legacy truncated messages that still include a complete SNI, while maintaining explicit bounds checks and avoiding out-of-bounds reads.

FILES CHANGED

- src/parser_v2.py (fixed clamping logic)
- SOLUTION_REPORT.md (this report)
