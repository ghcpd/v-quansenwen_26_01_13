"""
Parser v1: Compatible implementation that accepts legacy truncated messages.

This version clamps reads to available bytes and extracts SNI best-effort.
It was the original implementation that worked with all clients including
legacy embedded devices.
"""


def parse_client_hello(data: bytes) -> dict:
    """
    Parse a ClientHello-like binary message.
    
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
    
    # Calculate available payload bytes (clamp to actual data available)
    payload_start = 3
    available_payload = len(data) - payload_start
    effective_payload_len = min(total_len, available_payload)
    
    if effective_payload_len < 3:
        # Not enough bytes for extension header
        result["reason"] = "payload_too_short"
        return result
    
    payload = data[payload_start:payload_start + effective_payload_len]
    
    # Parse extension header
    ext_type = payload[0]
    if ext_type != 0x00:
        result["reason"] = "unsupported_extension"
        return result
    
    ext_len = (payload[1] << 8) | payload[2]
    
    # Available extension data (clamp to what's actually there)
    ext_data_start = 3
    available_ext_data = len(payload) - ext_data_start
    effective_ext_len = min(ext_len, available_ext_data)
    
    if effective_ext_len < 1:
        # Not enough bytes for name_len
        result["reason"] = "extension_data_too_short"
        return result
    
    ext_data = payload[ext_data_start:ext_data_start + effective_ext_len]
    
    # Parse SNI: 1 byte name_len + name bytes
    name_len = ext_data[0]
    available_name_bytes = len(ext_data) - 1
    effective_name_len = min(name_len, available_name_bytes)
    
    if effective_name_len > 0:
        name_bytes = ext_data[1:1 + effective_name_len]
        try:
            result["server_name"] = name_bytes.decode("ascii")
        except UnicodeDecodeError:
            result["server_name"] = ""
            result["reason"] = "invalid_encoding"
            return result
    
    result["accepted"] = True
    result["reason"] = "ok"
    return result
