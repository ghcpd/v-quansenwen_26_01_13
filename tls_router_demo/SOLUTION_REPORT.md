# Solution Report

## Root Cause
The regression in parser_v2.py was caused by strict length validation that rejected any message where declared lengths (total_len or ext_len) exceeded the available bytes in the buffer. This broke compatibility with legacy embedded devices that send slightly non-conformant messages with inflated length declarations, even though the actual data contains a complete SNI name.

## Solution
Modified parser_v2.py to clamp declared lengths to available bytes instead of rejecting outright, while maintaining strict validation for the SNI name length to ensure completeness. This preserves security by preventing out-of-bounds reads and requiring complete SNI data, while restoring business compatibility for legacy messages with truncated extension declarations.

Key changes:
- Clamp total_len and ext_len to available bytes
- Reject if SNI name_len exceeds available bytes after clamping
- Accept legacy messages only if complete SNI can be parsed safely</content>
<parameter name="filePath">c:\Users\v-quansenwen\work\bug-related\regression-0113\grok-fast\tls_router_demo\SOLUTION_REPORT.md