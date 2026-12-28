"""Unified fail-closed dedicated connector retirement gate (Phase C0, AG-14).

Any principal bound to a ``dedicated`` connector instance in ``retiring``,
``retiring_pending_file_removal``, or ``retired`` state is denied across all
protocol front ends, policy evaluation, OAuth code/token lifecycle, and Vault
access. Instances with ``principal_ownership = 'shared_legacy'`` never trigger
this gate.
"""
from __future__ import annotations

BLOCKED_STATES = ("retiring", "retiring_pending_file_removal", "retired")

_BLOCKED_SQL = (
    "SELECT 1 FROM connector_instances "
    "WHERE principal_id = ? AND principal_ownership = 'dedicated' "
    "AND state IN ('retiring', 'retiring_pending_file_removal', 'retired') LIMIT 1"
)


def dedicated_connector_blocked(conn, principal_id: str) -> bool:
    """Return True if ``principal_id`` owns a retiring or retired dedicated connector."""
    if not isinstance(principal_id, str) or not principal_id:
        return False
    return conn.execute(_BLOCKED_SQL, (principal_id,)).fetchone() is not None
