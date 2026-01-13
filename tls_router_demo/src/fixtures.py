"""
Helper functions to build binary ClientHello-like messages for testing.
"""

import struct


def build_client_hello(server_name: str, 
                       ext_len_override: int = None,
                       total_len_override: int = None,
                       truncate_ext_data: int = None) -> bytes:
    """
    Build a ClientHello-like binary message.
    
    Args:
        server_name: The server name (SNI) to include
        ext_len_override: If set, use this value for ext_len instead of actual
        total_len_override: If set, use this value for total_len instead of actual
        truncate_ext_data: If set, truncate ext_data to this many bytes
        
    Returns:
        bytes: The binary message
    """
    msg_type = 0x01
    ext_type = 0x00
    
    # Build SNI data: 1 byte name_len + name bytes
    name_bytes = server_name.encode("ascii")
    name_len = len(name_bytes)
    sni_data = bytes([name_len]) + name_bytes
    
    # Optionally truncate extension data
    if truncate_ext_data is not None:
        sni_data = sni_data[:truncate_ext_data]
    
    # Calculate or override ext_len
    actual_ext_len = len(sni_data)
    ext_len = ext_len_override if ext_len_override is not None else actual_ext_len
    
    # Build extension: 1 byte type + 2 bytes len + data
    extension = bytes([ext_type]) + struct.pack(">H", ext_len) + sni_data
    
    # Calculate or override total_len
    actual_total_len = len(extension)
    total_len = total_len_override if total_len_override is not None else actual_total_len
    
    # Build message: 1 byte type + 2 bytes len + payload
    message = bytes([msg_type]) + struct.pack(">H", total_len) + extension
    
    return message


def build_modern_client_hello(server_name: str) -> bytes:
    """
    Build a fully conformant ClientHello message.
    All lengths match actual data.
    """
    return build_client_hello(server_name)


def build_legacy_truncated_hello(server_name: str, 
                                  declared_ext_len: int) -> bytes:
    """
    Build a legacy-style ClientHello where ext_len is larger than actual data.
    
    This simulates legacy embedded devices that declare more extension data
    than they actually send.
    
    Args:
        server_name: The server name to include (will be fully present)
        declared_ext_len: The ext_len value to declare (should be > actual)
        
    Returns:
        bytes: The binary message with inflated ext_len
    """
    return build_client_hello(server_name, ext_len_override=declared_ext_len)


def build_truncated_payload_hello(server_name: str,
                                   declared_total_len: int) -> bytes:
    """
    Build a message where total_len is larger than actual payload.
    """
    return build_client_hello(server_name, total_len_override=declared_total_len)


def build_minimal_invalid_message() -> bytes:
    """
    Build a message that is too short to even contain headers.
    """
    return bytes([0x01, 0x00])  # Just msg_type and partial length
