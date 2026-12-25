"""Dependency-free identifier rules shared by the gateway and the protocol-neutral core.

This module must not import any protocol SDK (FastMCP, MCP, A2A, ...).
"""
from __future__ import annotations

import re

# Principal and group IDs.
PRINCIPAL_ID = re.compile(r"[a-z][a-z0-9-]{0,63}")
# Lower-case hex SHA-256 digest of a bearer token.
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def valid_display_name(name: object) -> bool:
    """A label for people: 1 to 64 characters, no surrounding spaces, and nothing
    unprintable (control characters, or invisible ones that reorder or hide text)."""
    return isinstance(name, str) and 1 <= len(name) <= 64 and name == name.strip() and name.isprintable()
