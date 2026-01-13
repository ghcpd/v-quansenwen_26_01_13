"""
Parser v2: Hardened implementation with strict length validation.

This version rejects any message where declared lengths exceed available bytes.
Intended to prevent potential out-of-bounds reads and data exposure.

Note: This stricter validation breaks compatibility with legacy clients
that send slightly non-conformant messages.
"""


def parse_client_hello(data: bytes) -> dict:
    """
    Parse a ClientHello-like binary message with strict validation.
    
    Returns:
        dict with keys:
            - "server_name": parsed SNI string or "" if missing/unparseable
            - "accepted": bool indicating if message was accepted
            - "reason": short string explaining the result
    """
    result = {"server_name": "", "accepted": False, "reason": ""}
    
    # Need at least 3 bytes for message header (1 byte type + 2 bytes length)
    if len(data) < 3:
        result["reason"] = "message_too_short"
        return result
    
    msg_type = data[0]
    if msg_type != 0x01:
        result["reason"] = "unsupported_message_type"
        return result
    
    total_len = (data[1] << 8) | data[2]
    
    # STRICT VALIDATION: Reject if declared total_len exceeds available bytes
    payload_start = 3
    available_payload = len(data) - payload_start
    if total_len > available_payload:
        result["reason"] = "invalid_length"
        return result
    
    if total_len < 3:
        # Not enough bytes for extension header
        result["reason"] = "payload_too_short"
        return result
    
    payload = data[payload_start:payload_start + total_len]
    
    # Parse extension header
    ext_type = payload[0]
    if ext_type != 0x00:
        result["reason"] = "unsupported_extension"
        return result
    
    ext_len = (payload[1] << 8) | payload[2]
    
    # STRICT VALIDATION: Reject if declared ext_len exceeds available bytes
    ext_data_start = 3
    available_ext_data = len(payload) - ext_data_start
    if ext_len > available_ext_data:
        result["reason"] = "invalid_length"
        return result
    
    if ext_len < 1:
        # Not enough bytes for name_len
        result["reason"] = "extension_data_too_short"
        return result
    
    ext_data = payload[ext_data_start:ext_data_start + ext_len]
    
    # Parse SNI: 1 byte name_len + name bytes
    name_len = ext_data[0]
    available_name_bytes = len(ext_data) - 1
    
    # STRICT VALIDATION: Reject if declared name_len exceeds available bytes
    if name_len > available_name_bytes:
        result["reason"] = "invalid_length"
        return result
    
    if name_len > 0:
        name_bytes = ext_data[1:1 + name_len]
        try:
            result["server_name"] = name_bytes.decode("ascii")
        except UnicodeDecodeError:
            result["server_name"] = ""
            result["reason"] = "invalid_encoding"
            return result
    
    result["accepted"] = True
    result["reason"] = "ok"
    return result
