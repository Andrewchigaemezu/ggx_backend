"""
Shared SQL query helpers for GGX services.
"""


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE/ILIKE wildcard characters (`\\`, `%`, `_`)."""
    return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
