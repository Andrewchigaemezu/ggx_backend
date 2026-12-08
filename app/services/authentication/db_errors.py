"""
Shared SQLAlchemy integrity-error inspection helpers for GGX authentication.
"""
from sqlalchemy.exc import IntegrityError

_SQLITE_UNIQUE_PREFIX = 'unique constraint failed:'


def extract_constraint_name(exc: IntegrityError) -> str | None:
    """Extract the PostgreSQL constraint name from an IntegrityError when available."""
    orig = getattr(exc, 'orig', exc)
    diag = getattr(orig, 'diag', None)
    constraint_name = getattr(diag, 'constraint_name', None)
    if isinstance(constraint_name, str) and constraint_name.strip():
        return constraint_name.strip()
    return None


def _normalize_column_token(value: str) -> str:
    return value.strip().strip('"`[]').lower()


def _column_target_matches(reported: str, expected: str) -> bool:
    """
    Compare a SQLite-reported column token (typically `table.column`) against an
    expected target (`table.column` or unqualified `column`) using exact equality.
    """
    norm_reported = _normalize_column_token(reported)
    norm_expected = _normalize_column_token(expected)
    if not norm_reported or not norm_expected:
        return False

    if '.' in norm_expected:
        return norm_reported == norm_expected

    reported_column = norm_reported.rsplit('.', 1)[-1]
    return reported_column == norm_expected


def matches_unique_constraint(
    exc: IntegrityError,
    constraint_name: str,
    *,
    sqlite_target: str | None = None,
) -> bool:
    """
    Determine whether an IntegrityError represents a violation of `constraint_name`.

    Checks PostgreSQL's structured `diag.constraint_name` first with exact equality,
    then falls back strictly to structured SQLite `UNIQUE constraint failed:` output
    comparing exact index name or exact normalized column targets (including
    multi-column composite targets).
    """
    detected_name = extract_constraint_name(exc)
    if detected_name is not None:
        return detected_name == constraint_name

    orig = getattr(exc, 'orig', exc)
    orig_msg = str(orig).strip().lower()
    if not orig_msg.startswith(_SQLITE_UNIQUE_PREFIX):
        return False

    detail = orig_msg[len(_SQLITE_UNIQUE_PREFIX):].strip()
    if not detail:
        return False

    if detail.startswith('index '):
        reported_index = detail[len('index '):].strip().strip("'\"`")
        return reported_index == constraint_name.strip().lower()

    if not sqlite_target:
        return False

    reported_columns = [part.strip() for part in detail.split(',') if part.strip()]
    expected_columns = [part.strip() for part in sqlite_target.split(',') if part.strip()]
    if not reported_columns or len(reported_columns) != len(expected_columns):
        return False

    return all(
        _column_target_matches(reported, expected)
        for reported, expected in zip(reported_columns, expected_columns)
    )
