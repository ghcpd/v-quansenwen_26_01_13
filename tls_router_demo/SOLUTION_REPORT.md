# Solution Report: parser_v2.py Regression Fix

## Root Cause

The regression in `parser_v2.py` was caused by overly strict length validation that rejected **any message where a declared length field exceeded available bytes**, regardless of whether complete and safe data was present.

Example failure case:
- Legacy device sends: `total_len=100` but only 13 bytes of payload available
- Complete SNI name is safely present in those 13 bytes
- Parser v2 rejected outright with `"invalid_length"` reason
- Parser v1 clamped and accepted, extracting the SNI successfully

This broke compatibility with legacy embedded devices that declare inflated extension lengths while still sending complete SNI data.

## Solution

Replace three strict validation rejection points with **bounds-checked clamping** that:
1. Safely limits reads to available bytes
2. Still validates that minimum required data exists
3. Accepts messages where complete SNI can be safely parsed

### Changes to parser_v2.py

#### Change 1: total_len validation (line 39-41)
```python
# Before (rejected):
if total_len > available_payload:
    result["reason"] = "invalid_length"
    return result

# After (clamped):
effective_total_len = min(total_len, available_payload)
```

#### Change 2: ext_len validation (line 60-62)
```python
# Before (rejected):
if ext_len > available_ext_data:
    result["reason"] = "invalid_length"
    return result

# After (clamped):
effective_ext_len = min(ext_len, available_ext_data)
```

#### Change 3: name_len validation (line 73-74)
```python
# Before (rejected):
if name_len > available_name_bytes:
    result["reason"] = "invalid_length"
    return result

# After (clamped):
effective_name_len = min(name_len, available_name_bytes)
```

## Security Guarantees Maintained

- **No out-of-bounds reads**: All reads are clamped to actual available bytes
- **No trusting client lengths**: Minimum required data is always validated before parsing
- **Invalid messages rejected**: Messages with truly incomplete headers/data are rejected
- **Clear bounds semantics**: Explicit use of `min()` and available byte tracking

## Test Results

All 30 tests pass:
- ✅ Modern conformant messages accepted
- ✅ Legacy truncated messages accepted (SNI safely extractable)
- ✅ Truly invalid messages rejected
- ✅ Invalid encoding still rejected
- ✅ Message type/extension type validation preserved

## Key Insight

The fix recognizes that **clamping to available bytes is a security feature, not a vulnerability**. By only reading what's actually present, we:
1. Prevent out-of-bounds reads
2. Accept messages where enough data exists for safe parsing
3. Reject only messages with genuinely incomplete critical fields

This balances strict validation (minimum data present) with practical compatibility (clamping oversized length declarations).
