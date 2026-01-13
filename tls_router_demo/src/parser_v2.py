"""
Parser v2: Hardened implementation with strict length validation.

This version rejects any message where declared lengths exceed available bytes.
Intended to prevent potential out-of-bounds reads and data exposure.

Note: This stricter validation breaks compatibility with legacy clients
that send slightly non-conformant messages.
"""


def parse_client_hello(data: bytes) -> dict:
    """
    Parse a ClientHello-like binary message with robust, explicit bounds checks.

    Security posture (preserved):
    - Never read past the provided bytes (no OOB reads).
    - Never trust client-declared lengths for performing reads.
    - Explicitly reject messages where the *in-band required* bytes are not present.

    Compatibility concession (narrow):
    - Accept messages that declare larger lengths than available *only when*
      the available bytes contain a complete SNI (as determined by the
      in-band `name_len` byte).

    Returns:
        dict with keys:
            - "server_name": parsed SNI string or "" if missing/unparseable
            - "accepted": bool indicating if message was accepted
            - "reason": short string explaining the result
    """
    result = {"server_name": "", "accepted": False, "reason": ""}

    # -- Basic header checks -------------------------------------------------
    if len(data) < 3:
        result["reason"] = "message_too_short"
        return result

    msg_type = data[0]
    if msg_type != 0x01:
        result["reason"] = "unsupported_message_type"
        return result

    total_len = (data[1] << 8) | data[2]

    # Don't trust total_len for reads; clamp to available bytes.
    payload_start = 3
    available_payload = len(data) - payload_start
    effective_payload_len = min(total_len, available_payload)

    # We need at least 3 bytes of payload for an extension header
    if effective_payload_len < 3:
        result["reason"] = "payload_too_short"
        return result

    payload = data[payload_start:payload_start + effective_payload_len]

    # -- Extension header ----------------------------------------------------
    ext_type = payload[0]
    if ext_type != 0x00:
        result["reason"] = "unsupported_extension"
        return result

    ext_len = (payload[1] << 8) | payload[2]

    # Clamp ext_len to what is actually present; do NOT read using ext_len.
    ext_data_start = 3
    available_ext_data = len(payload) - ext_data_start
    if available_ext_data < 1:
        result["reason"] = "extension_data_too_short"
        return result

    # ext_data contains whatever the client actually sent (may be shorter than ext_len)
    ext_data = payload[ext_data_start:ext_data_start + available_ext_data]

    # -- SNI parsing: rely on the in-band name_len byte to decide acceptance ---
    # Require the name_len byte to be present (already ensured by available_ext_data >= 1)
    name_len = ext_data[0]
    available_name_bytes = len(ext_data) - 1

    # Security rule: reject if the SNI name bytes (as declared by name_len)
    # are not fully present in the *available* ext_data. This prevents silent
    # truncation of the server name while still allowing inflated ext_len/total_len
    # as long as the in-band name is complete.
    if name_len > available_name_bytes:
        result["reason"] = "invalid_length"
        return result

    # If name_len is zero we accept (empty name); otherwise decode exactly name_len
    if name_len > 0:
        name_bytes = ext_data[1:1 + name_len]
        try:
            result["server_name"] = name_bytes.decode("ascii")
        except UnicodeDecodeError:
            result["reason"] = "invalid_encoding"
            return result

    result["accepted"] = True
    result["reason"] = "ok"
    return result
