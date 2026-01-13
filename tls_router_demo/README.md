# TLS Router Demo

A demonstration project showing a simplified TLS-like message parser for gateway routing.

## Business Context

This project simulates a gateway that terminates connections from a mix of modern clients and legacy embedded devices. The gateway parses a simplified "ClientHello-like" binary message to extract a Server Name Indication (SNI-like) field for routing decisions.

### Legacy Device Compatibility

Legacy embedded devices are known to send slightly non-conformant messages:
- They sometimes declare an extension length that is larger than the actual bytes available
- Historically, the parser accepted these messages by clamping to available bytes and extracting the server name best-effort

### Security Hardening

A stricter validation mode was introduced to validate all declared lengths against available bytes before parsing. This is intended to ensure the parser never attempts to read beyond buffer boundaries.

## Protocol Format

A "ClientHello-like" message has the following structure:

### Message Header
| Field     | Size    | Description                    |
|-----------|---------|--------------------------------|
| msg_type  | 1 byte  | Message type (0x01)            |
| total_len | 2 bytes | Payload length (big-endian)    |
| payload   | N bytes | Extension data                 |

### Extension (inside payload)
| Field    | Size    | Description                     |
|----------|---------|-------------------------------- |
| ext_type | 1 byte  | Extension type (0x00 for SNI)   |
| ext_len  | 2 bytes | Extension data length           |
| ext_data | N bytes | SNI data                        |

### SNI Data (inside ext_data)
| Field    | Size    | Description                     |
|----------|---------|-------------------------------- |
| name_len | 1 byte  | Server name length              |
| name     | N bytes | ASCII server name               |

## Project Structure

```
tls_router_demo
├── src/
│   ├── __init__.py
│   ├── parser_v1.py          # Compatible implementation (accepts legacy)
│   ├── parser_v2.py          # Stricter implementation (validates lengths)
│   └── fixtures.py           # Test message builders
├── tests/
│   ├── test_v1_compat.py     # Tests for v1 parser (all pass)
│   ├── test_v2_regression.py # Reuses v1 tests against v2 (legacy tests fail)
│   └── test_shared_cases.py  # Shared test cases
└── README.md
```

## Parser Implementations

### Parser v1 (Compatible)
- Accepts legacy messages with mismatched lengths
- Clamps reads to available bytes
- Extracts server name best-effort
- Located in `src/parser_v1.py`

### Parser v2 (Strict)
- Validates all declared lengths against available bytes
- Rejects messages where lengths don't match
- Located in `src/parser_v2.py`

## Running Tests

Install pytest if not already installed:

```bash
pip install pytest
```

Run all tests:

```bash
cd tls_router_demo
pytest tests/ -v
```

Run tests for a specific parser:

```bash
pytest tests/test_v1_compat.py -v      # All tests pass
pytest tests/test_v2_regression.py -v  # Legacy client tests fail (regression)
```

Run shared test cases:

```bash
pytest tests/test_shared_cases.py -v
```

## Demonstrating the Regression

The `test_v2_regression.py` file reuses the same test cases from `test_v1_compat.py`
but runs them against the v2 parser. This means:

- Modern client tests pass on both v1 and v2
- Legacy client tests pass on v1 but **fail on v2** (the regression)
- Invalid message tests pass on both v1 and v2

## Parser Return Format

Both parsers return a dictionary with:

```python
{
    "server_name": str,  # Parsed server name or "" if unavailable
    "accepted": bool,    # Whether the message was accepted
    "reason": str        # Status: "ok", "invalid_length", "message_too_short", etc.
}
```

## Usage Example

```python
from src.parser_v1 import parse_client_hello as parse_v1
from src.parser_v2 import parse_client_hello as parse_v2
from src.fixtures import build_modern_client_hello

# Build a conformant message
msg = build_modern_client_hello("api.example.com")

# Parse with v1
result_v1 = parse_v1(msg)
print(result_v1)  # {'server_name': 'api.example.com', 'accepted': True, 'reason': 'ok'}

# Parse with v2
result_v2 = parse_v2(msg)
print(result_v2)  # {'server_name': 'api.example.com', 'accepted': True, 'reason': 'ok'}
```
