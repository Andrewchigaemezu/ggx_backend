"""
Shared validation helpers, immutability exceptions, and concurrency documentation
for GGX Phase 3A Catalogue models.

Global Locking Order (required for later Phase 3A services):
    All schema mutation and publication transactions MUST acquire row-level
    locks (`FOR UPDATE`) in deterministic ascending UUID order:
        Game (id ASC) -> GamePlatform (id ASC)
"""
from contextlib import contextmanager
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, localcontext
import math
import re
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session
from sqlalchemy.orm.base import NO_VALUE
from app.models.permission import SNAKE_CASE_PATTERN

SLUG_PATTERN = re.compile(r'^[a-z0-9]+(?:-[a-z0-9]+)*$')
_NUMERIC_SCALE_QUANTIZER = Decimal('0.0001')
_MAX_NUMERIC_ABS = Decimal('99999999999999.9999')  # Numeric(18, 4) upper bound
_ISOLATED_DECIMAL_PREC = 38

VALIDATION_ATTRS_BY_TYPE: dict[str, frozenset[str]] = {
    'text': frozenset({'min_length', 'max_length', 'regex_pattern'}),
    'long_text': frozenset({'min_length', 'max_length', 'regex_pattern'}),
    'number': frozenset({'min_value', 'max_value', 'allow_decimal'}),
    'date': frozenset({'min_date', 'max_date'}),
    'select': frozenset({'min_selections', 'max_selections'}),
    'multi_select': frozenset({'min_selections', 'max_selections'}),
    'boolean': frozenset(),
}

ALL_VALIDATION_ATTRS: tuple[str, ...] = (
    'min_length',
    'max_length',
    'regex_pattern',
    'min_value',
    'max_value',
    'allow_decimal',
    'min_date',
    'max_date',
    'min_selections',
    'max_selections',
)

GLOBAL_CATALOGUE_LOCK_ORDER = (
    'Game (id ASC)',
    'GamePlatform (id ASC)',
)


class CatalogueImmutabilityError(RuntimeError):
    """
    Raised when code attempts to alter published-locked identifiers/types or
    permanently delete published catalogue configuration records.
    """


class CatalogueConfigVersionImmutabilityError(RuntimeError):
    """
    Raised when code attempts to update or delete an immutable
    GamePlatformConfigVersion snapshot.
    """


def validate_bounded_string(
    value: object,
    field_name: str,
    max_length: int,
    *,
    required: bool = True,
    allow_blank_to_none: bool = False,
) -> str | None:
    """Validate and trim a bounded string field."""
    if value is None:
        if required:
            raise ValueError(f"{field_name} is required.")
        return None
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        if allow_blank_to_none and not required:
            return None
        raise ValueError(f"{field_name} cannot be empty.")
    if len(stripped) > max_length:
        raise ValueError(
            f"{field_name} exceeds maximum length of {max_length} characters."
        )
    return stripped


def validate_slug_value(value: object, field_name: str = 'slug', max_length: int = 100) -> str:
    """Normalize and validate a lowercase hyphenated slug identifier."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")
    normalized = value.strip().lower()
    if not normalized:
        raise ValueError(f"{field_name} cannot be empty.")
    if len(normalized) > max_length:
        raise ValueError(
            f"{field_name} exceeds maximum length of {max_length} characters."
        )
    if SLUG_PATTERN.fullmatch(normalized) is None:
        raise ValueError(
            f"Invalid {field_name} '{normalized}'. Use lowercase letters, digits, and single hyphens."
        )
    return normalized


def validate_snake_case_identifier(
    value: object,
    field_name: str,
    max_length: int = 64,
) -> str:
    """Normalize and validate a lowercase snake_case machine identifier."""
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")
    normalized = value.strip().lower()
    if not normalized:
        raise ValueError(f"{field_name} cannot be empty.")
    if len(normalized) > max_length:
        raise ValueError(
            f"{field_name} exceeds maximum length of {max_length} characters."
        )
    if SNAKE_CASE_PATTERN.fullmatch(normalized) is None:
        raise ValueError(
            f"Invalid {field_name} '{normalized}'. Must follow lowercase snake_case."
        )
    return normalized


def validate_non_negative_int(
    value: object,
    field_name: str,
    *,
    required: bool = True,
) -> int | None:
    """Validate an integer >= 0 (explicitly rejecting booleans)."""
    if value is None:
        if required:
            raise ValueError(f"{field_name} is required.")
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer.")
    if value < 0:
        raise ValueError(f"{field_name} must be >= 0.")
    return value


def validate_numeric_bound(value: object, field_name: str) -> Decimal | None:
    """
    Validate and normalize a numeric bound for Numeric(18, 4) storage using
    context-independent `Decimal.as_tuple()` scale inspection, without silently
    rounding values beyond 4 fractional digits.

    Accepted input types:
    - `None`: returns `None`
    - `int` (excluding `bool`): exact integer converted to Decimal(..., scale=4)
    - `Decimal`: must be finite with <= 4 non-zero fractional digits and
      `abs(val) <= 99999999999999.9999`
    - `float`: must be finite; converted via `str(value)` (rejects artifacts with
      non-zero digits past 4 decimal places)
    - `str`: trimmed non-empty decimal string (underscores rejected)
    """
    if value is None:
        return None
    if isinstance(value, bool):
        raise TypeError(f"{field_name} cannot be a boolean.")

    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{field_name} must be a finite number.")
        dec = Decimal(str(value))
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped or '_' in stripped:
            raise ValueError(f"{field_name} must be a valid numeric string.")
        try:
            dec = Decimal(stripped)
        except InvalidOperation as exc:
            raise ValueError(f"{field_name} must be a valid numeric value.") from exc
    else:
        raise TypeError(f"{field_name} must be a numeric value or None.")

    if not dec.is_finite():
        raise ValueError(f"{field_name} must be a finite number.")

    _, digits, exponent = dec.as_tuple()
    if all(d == 0 for d in digits):
        return Decimal('0.0000')

    if isinstance(exponent, int) and exponent < 0:
        frac_span = min(len(digits), -exponent)
        trailing_zeros = 0
        for digit in reversed(digits[-frac_span:]):
            if digit == 0:
                trailing_zeros += 1
            else:
                break
        effective_scale = (-exponent) - trailing_zeros
        if effective_scale > 4:
            raise ValueError(
                f"{field_name} exceeds maximum scale of 4 decimal places; "
                "provide at most 4 decimal places."
            )

    if dec.copy_abs() > _MAX_NUMERIC_ABS:
        raise ValueError(
            f"{field_name} exceeds Numeric(18, 4) maximum precision range."
        )

    with localcontext() as ctx:
        ctx.prec = _ISOLATED_DECIMAL_PREC
        return dec.quantize(_NUMERIC_SCALE_QUANTIZER)


def validate_regex_pattern_value(value: object, field_name: str = 'regex_pattern') -> str | None:
    """Validate an optional bounded regex pattern string and verify it compiles."""
    if value is None:
        return None
    validated = validate_bounded_string(value, field_name, 255, required=True)
    try:
        re.compile(validated)
    except re.error as exc:
        raise ValueError(f"Invalid {field_name}: {exc}") from exc
    return validated


def validate_date_bound_value(value: object, field_name: str) -> date | None:
    """Validate an optional `datetime.date` bound (rejecting `datetime` and non-dates)."""
    if value is None:
        return None
    if isinstance(value, datetime) or not isinstance(value, date):
        raise TypeError(f"{field_name} must be a datetime.date instance or None.")
    return value


def validate_validation_rules_for_type(
    field_type: str,
    values: dict[str, object],
    *,
    attr_suffix: str = '',
) -> None:
    """
    Validate that populated validation settings match `field_type`, paired
    min/max bounds are consistently ordered, and regex patterns compile.
    Shared by both `GameListingField` and `GamePlatformFieldOverride`.
    """
    if field_type not in VALIDATION_ATTRS_BY_TYPE:
        raise ValueError(
            f"Invalid field_type '{field_type}'. "
            f"Allowed types: {', '.join(sorted(VALIDATION_ATTRS_BY_TYPE))}"
        )

    allowed = VALIDATION_ATTRS_BY_TYPE[field_type]
    disallowed = [
        f"{attr}{attr_suffix}"
        for attr in ALL_VALIDATION_ATTRS
        if attr not in allowed and values.get(attr) is not None
    ]
    if disallowed:
        raise ValueError(
            f"Validation setting(s) {', '.join(disallowed)} are not allowed for "
            f"field_type '{field_type}'."
        )

    min_length = values.get('min_length')
    max_length = values.get('max_length')
    if min_length is not None and max_length is not None and max_length < min_length:
        raise ValueError(f"max_length{attr_suffix} must be >= min_length{attr_suffix}.")

    min_value = values.get('min_value')
    max_value = values.get('max_value')
    if min_value is not None and max_value is not None and max_value < min_value:
        raise ValueError(f"max_value{attr_suffix} must be >= min_value{attr_suffix}.")

    min_date = values.get('min_date')
    max_date = values.get('max_date')
    if min_date is not None and max_date is not None and max_date < min_date:
        raise ValueError(f"max_date{attr_suffix} must be >= min_date{attr_suffix}.")

    min_selections = values.get('min_selections')
    max_selections = values.get('max_selections')
    if min_selections is not None and max_selections is not None and max_selections < min_selections:
        raise ValueError(
            f"max_selections{attr_suffix} must be >= min_selections{attr_suffix}."
        )

    regex_pattern = values.get('regex_pattern')
    if regex_pattern is not None:
        try:
            validate_regex_pattern_value(
                regex_pattern,
                field_name=f"regex_pattern{attr_suffix}",
            )
        except TypeError as exc:
            raise ValueError(str(exc)) from exc


def get_committed_first_published_at(target, executor=None):
    """
    Return the authoritative committed `first_published_at` value on a persistent
    instance, querying `executor` (Session or Connection) directly when available
    so expired/unloaded ORM states or in-session mutations cannot mask publication.
    """
    insp = inspect(target)
    if executor is not None and insp.persistent and getattr(target, 'id', None) is not None:
        model_cls = type(target)
        return executor.execute(
            select(model_cls.first_published_at).where(model_cls.id == target.id)
        ).scalar_one_or_none()

    attr_state = insp.attrs.first_published_at
    if attr_state.loaded_value is NO_VALUE and insp.persistent:
        return getattr(target, 'first_published_at')

    hist = attr_state.history
    if hist.deleted:
        return hist.deleted[0]
    if hist.unchanged:
        return hist.unchanged[0]
    return None


def _datetimes_equal(lhs: datetime | None, rhs: datetime | None) -> bool:
    """Compare two optional datetimes while normalizing naive SQLite values as UTC."""
    if lhs is None or rhs is None:
        return lhs is rhs
    lhs_utc = lhs.astimezone(timezone.utc) if lhs.tzinfo is not None else lhs.replace(tzinfo=timezone.utc)
    rhs_utc = rhs.astimezone(timezone.utc) if rhs.tzinfo is not None else rhs.replace(tzinfo=timezone.utc)
    return lhs_utc == rhs_utc


def _is_instance_deleted(obj, executor=None) -> bool:
    """Return True if an ORM instance is scheduled for deletion or already deleted."""
    insp = inspect(obj)
    if insp.deleted or bool(getattr(insp, 'was_deleted', False)):
        return True
    if isinstance(executor, Session) and obj in executor.deleted:
        return True
    obj_session = insp.session
    if obj_session is not None and obj in obj_session.deleted:
        return True
    return False


def resolve_parent_record(
    executor,
    model_cls,
    rel_obj,
    fk_id,
    *,
    rel_name: str,
    fk_name: str,
    required: bool = True,
    columns: tuple = (),
):
    """
    Resolve a parent model record from an explicit relationship object, pending
    Session additions, Session identity map / database, or Connection query.

    - Validates that a supplied `rel_obj` is an instance of `model_cls`, is not
      scheduled for deletion or already deleted, and matches any supplied `fk_id`
      (rejecting `fk_id` paired with a transient relationship whose UUID is None).
    - Preserves valid transient and same-Session pending relationship-only parents.
    - When `executor` is available, verifies persistent/detached relationship objects
      still correspond to an existing database record without unnecessary queries
      when the active Session already holds reliable state.
    - Returns an ORM instance for Session/relationship paths or a SQLAlchemy Row
      when selecting columns on a Connection.
    """
    if rel_obj is not None:
        if not isinstance(rel_obj, model_cls):
            raise TypeError(f"{rel_name} must be a {model_cls.__name__} instance.")
        if _is_instance_deleted(rel_obj, executor):
            raise ValueError(f"{rel_name} is marked for deletion or has already been deleted.")
        if fk_id is not None and rel_obj.id != fk_id:
            raise ValueError(f"{rel_name} does not match {fk_name}.")

        rel_insp = inspect(rel_obj)
        if rel_insp.transient:
            return rel_obj
        if rel_insp.pending:
            if isinstance(executor, Session) and rel_insp.session is not executor:
                if rel_obj.id is None:
                    raise ValueError(
                        f"{rel_name} is pending in a different Session and cannot be resolved."
                    )
                found = executor.get(model_cls, rel_obj.id)
                if found is None:
                    raise ValueError(f"Referenced {model_cls.__name__} ({rel_obj.id}) does not exist.")
                if _is_instance_deleted(found, executor):
                    raise ValueError(
                        f"Referenced {model_cls.__name__} ({rel_obj.id}) is marked for deletion."
                    )
                return found
            return rel_obj

        # Persistent or detached object with DB identity
        if rel_obj.id is None:
            raise ValueError(f"{rel_name} has no valid primary key.")

        if executor is not None:
            if isinstance(executor, Session):
                if rel_insp.persistent and rel_insp.session is executor:
                    return rel_obj
                found = executor.get(model_cls, rel_obj.id)
                if found is None:
                    raise ValueError(
                        f"Stale detached {rel_name} ({rel_obj.id}) no longer exists in database."
                    )
                if _is_instance_deleted(found, executor):
                    raise ValueError(
                        f"Referenced {model_cls.__name__} ({rel_obj.id}) is marked for deletion."
                    )
                return found

            exists = executor.execute(
                select(model_cls.id).where(model_cls.id == rel_obj.id)
            ).scalar_one_or_none()
            if exists is None:
                raise ValueError(
                    f"Stale or nonexistent {rel_name} ({rel_obj.id}) does not exist in database."
                )

        return rel_obj

    if fk_id is None:
        if required:
            raise ValueError(f"Missing required {rel_name} ({fk_name}) reference.")
        return None

    if executor is None:
        if required:
            raise ValueError(f"Cannot resolve {rel_name} ({fk_name}={fk_id}) without an executor.")
        return None

    if isinstance(executor, Session):
        for pending in executor.new:
            if isinstance(pending, model_cls) and pending.id == fk_id:
                if _is_instance_deleted(pending, executor):
                    raise ValueError(
                        f"Referenced {model_cls.__name__} ({fk_id}) is marked for deletion."
                    )
                return pending
        found = executor.get(model_cls, fk_id)
        if found is not None:
            if _is_instance_deleted(found, executor):
                raise ValueError(
                    f"Referenced {model_cls.__name__} ({fk_id}) is marked for deletion."
                )
            return found
        raise ValueError(f"Referenced {model_cls.__name__} ({fk_id}) does not exist.")

    select_cols = columns if columns else tuple(model_cls.__table__.c)
    row = executor.execute(
        select(*select_cols).where(model_cls.id == fk_id)
    ).one_or_none()
    if row is None:
        raise ValueError(f"Referenced {model_cls.__name__} ({fk_id}) does not exist.")
    return row


def assert_published_immutable_attrs_unchanged(
    target,
    immutable_attrs: tuple[str, ...],
    entity_label: str,
    *,
    executor=None,
) -> None:
    """
    Prevent modifying immutable attributes (or resetting/altering `first_published_at`)
    once a record has been included in a published configuration snapshot, or
    mutating immutable attributes in the same flush that marks first publication.
    """
    committed_published_at = get_committed_first_published_at(target, executor=executor)
    insp = inspect(target)
    pub_attr_state = insp.attrs.first_published_at

    if committed_published_at is not None:
        current_pub = (
            target.first_published_at
            if pub_attr_state.loaded_value is not NO_VALUE
            else (
                pub_attr_state.history.added[0]
                if pub_attr_state.history.added
                else committed_published_at
            )
        )
        if current_pub is not None and not isinstance(current_pub, datetime):
            raise TypeError(f"{entity_label}.first_published_at must be a datetime instance or None.")
        if not _datetimes_equal(current_pub, committed_published_at) or (
            pub_attr_state.history.has_changes() and current_pub is None
        ):
            raise CatalogueImmutabilityError(
                f"{entity_label}.first_published_at cannot be modified after publication."
            )
    else:
        assigned_pub = (
            pub_attr_state.history.added[0]
            if pub_attr_state.history.added
            else (target.first_published_at if pub_attr_state.loaded_value is not NO_VALUE else None)
        )
        if assigned_pub is None:
            return
        if not isinstance(assigned_pub, datetime):
            raise TypeError(f"{entity_label}.first_published_at must be a datetime instance or None.")

    changed = [
        attr for attr in immutable_attrs
        if insp.attrs[attr].history.has_changes()
    ]
    if changed:
        raise CatalogueImmutabilityError(
            f"{entity_label} attribute(s) {', '.join(changed)} are immutable after published use."
        )


_PUB_AUTH_SESSION_INFO_KEY = '_ggx_catalogue_publication_authorizations'


def _require_tz_aware_datetime(value: object, field_name: str) -> datetime:
    """Validate that `value` is a timezone-aware `datetime` instance."""
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime instance.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware datetime.")
    return value


def _get_validated_pub_auth_registry(session: Session) -> dict[tuple[type, object], tuple[object, datetime, int]] | None:
    """
    Retrieve and validate an existing Session publication-authorization registry
    without creating an empty entry on lookup failure.
    """
    if _PUB_AUTH_SESSION_INFO_KEY not in session.info:
        return None

    registry = session.info[_PUB_AUTH_SESSION_INFO_KEY]
    if not isinstance(registry, dict):
        raise CatalogueImmutabilityError(
            "Corrupted publication authorization registry in Session.info."
        )

    for key, value in registry.items():
        if (
            not isinstance(key, tuple)
            or len(key) != 2
            or not isinstance(key[0], type)
            or not hasattr(key[0], 'first_published_at')
            or key[1] is None
        ):
            raise CatalogueImmutabilityError(
                "Malformed key in Session publication authorization registry."
            )
        if (
            not isinstance(value, tuple)
            or len(value) != 3
            or value[0] is None
            or not isinstance(value[1], datetime)
            or value[1].tzinfo is None
            or value[1].utcoffset() is None
            or isinstance(value[2], bool)
            or not isinstance(value[2], int)
        ):
            raise CatalogueImmutabilityError(
                "Malformed entry in Session publication authorization registry."
            )

    return registry


@contextmanager
def authorize_first_publication(
    session: Session,
    targets,
    published_at: datetime,
):
    """
    Narrowly scoped Session authorization for setting `first_published_at` on one
    or more persisted draft catalogue records during explicit publication.

    Multi-target behavior:
        Supplying a supported collection (`list`, `tuple`, `set`, `frozenset`) binds
        each target record independently to the same expected timezone-aware
        `published_at` timestamp; duplicate target identities in the same request
        are explicitly rejected.

    Service-layer usage contract:
        The publication service must assign `record.first_published_at = published_at`
        and call `session.flush()` while this context manager is active. Any exit
        (normal or via exception) clears only entries registered for this token.

    Constraints enforced at entry:
    - `session` must be a SQLAlchemy `Session`; `published_at` must be a timezone-aware `datetime`.
    - Any pre-existing Session authorization registry must pass structural validation.
    - Every target record must be persistent in `session`, not deleted or scheduled
      for deletion, carry a valid primary key, have no existing committed or in-memory
      `first_published_at`, and not be a Mode A `GamePlatformFieldOptionOverride`.
    - Nested/overlapping authorizations for an already-authorized record are rejected.
    """
    from app.models.game_platform_field_option_override import GamePlatformFieldOptionOverride

    if not isinstance(session, Session):
        raise TypeError("session must be a SQLAlchemy Session instance.")
    _require_tz_aware_datetime(published_at, 'published_at')

    if isinstance(targets, (list, tuple, set, frozenset)):
        target_list = list(targets)
    elif targets is None or isinstance(targets, (str, bytes, dict)):
        raise TypeError("targets must be a catalogue model instance or non-mapping collection of instances.")
    else:
        target_list = [targets]

    if not target_list:
        raise ValueError("authorize_first_publication requires at least one target record.")

    existing_registry = _get_validated_pub_auth_registry(session)
    auth_token = object()
    registered_keys: list[tuple[type, object]] = []
    seen_instance_ids: set[int] = set()

    for rec in target_list:
        model_cls = type(rec)
        if not hasattr(model_cls, 'first_published_at'):
            raise TypeError(f"{model_cls.__name__} does not support first_published_at publication markers.")

        if isinstance(rec, GamePlatformFieldOptionOverride) and not rec.is_platform_addition:
            raise ValueError("Mode A inherited-option overrides cannot be authorized for first_published_at.")

        rec_insp = inspect(rec)
        if not rec_insp.persistent or rec_insp.session is not session:
            raise ValueError(
                f"{model_cls.__name__} must be a persistent record attached to the authorizing Session."
            )
        if _is_instance_deleted(rec, session):
            raise ValueError(
                f"{model_cls.__name__} is marked for deletion or deleted and cannot be published."
            )
        if getattr(rec, 'id', None) is None:
            raise ValueError(f"{model_cls.__name__} must have a persisted primary key before publication.")

        pub_attr = rec_insp.attrs.first_published_at
        if (
            (pub_attr.loaded_value is not NO_VALUE and rec.first_published_at is not None)
            or any(v is not None for v in pub_attr.history.added)
        ):
            raise CatalogueImmutabilityError(
                f"{model_cls.__name__}.first_published_at cannot be pre-assigned outside "
                "an active authorization scope."
            )

        if get_committed_first_published_at(rec, executor=session) is not None:
            raise CatalogueImmutabilityError(
                f"{model_cls.__name__} is already published and cannot be re-authorized."
            )

        auth_key = (model_cls, rec.id)
        if id(rec) in seen_instance_ids or auth_key in registered_keys:
            raise ValueError(
                f"Duplicate target {model_cls.__name__} ({rec.id}) in authorize_first_publication()."
            )
        if existing_registry is not None and auth_key in existing_registry:
            raise CatalogueImmutabilityError(
                f"{model_cls.__name__} ({rec.id}) already has an active publication authorization."
            )
        seen_instance_ids.add(id(rec))
        registered_keys.append(auth_key)

    registry = existing_registry if existing_registry is not None else {}
    for rec, auth_key in zip(target_list, registered_keys):
        registry[auth_key] = (auth_token, published_at, id(rec))
    session.info[_PUB_AUTH_SESSION_INFO_KEY] = registry

    try:
        yield
    finally:
        current_registry = session.info.get(_PUB_AUTH_SESSION_INFO_KEY)
        if isinstance(current_registry, dict):
            for auth_key in registered_keys:
                entry = current_registry.get(auth_key)
                if isinstance(entry, tuple) and len(entry) == 3 and entry[0] is auth_token:
                    current_registry.pop(auth_key, None)
            if not current_registry:
                session.info.pop(_PUB_AUTH_SESSION_INFO_KEY, None)


def _verify_first_publication_authorized(target, assigned_pub: datetime, entity_label: str, *, executor=None) -> None:
    """
    Verify that a persisted draft transitioning `first_published_at` from NULL to
    `assigned_pub` holds an exact active Session authorization for this record
    and timezone-aware timestamp.
    """
    _require_tz_aware_datetime(assigned_pub, f"{entity_label}.first_published_at")

    insp = inspect(target)
    owning_session = executor if isinstance(executor, Session) else insp.session
    if owning_session is None:
        raise CatalogueImmutabilityError(
            f"{entity_label}.first_published_at cannot be assigned without an owning Session authorization."
        )

    registry = _get_validated_pub_auth_registry(owning_session)
    if registry is None:
        raise CatalogueImmutabilityError(
            f"{entity_label}.first_published_at assignment requires an active authorize_first_publication() scope."
        )

    auth_key = (type(target), getattr(target, 'id', None))
    entry = registry.get(auth_key)
    if entry is None or entry[2] != id(target):
        raise CatalogueImmutabilityError(
            f"{entity_label}.first_published_at assignment is not authorized for this record."
        )

    _, authorized_ts, _ = entry
    if not _datetimes_equal(assigned_pub, authorized_ts):
        raise CatalogueImmutabilityError(
            f"{entity_label}.first_published_at does not match the authorized publication timestamp."
        )


def enforce_publication_marker_and_immutability(
    target,
    immutable_attrs: tuple[str, ...],
    entity_label: str,
    *,
    executor=None,
) -> None:
    """
    Shared publication-marker and immutability guard across INSERT, flush, and UPDATE:
    1. Rejects inserting a new unpersisted record with `first_published_at` already set
       (preventing fabricated historical markers outside the publication workflow).
    2. On persisted drafts (`committed first_published_at IS NULL`), rejects unassigned
       direct `first_published_at` mutation unless an active Session authorization from
       `authorize_first_publication()` matches the exact record and timestamp, while
       still enforcing that immutable attrs are not mutated in the same flush.
    3. Once committed, preserves `first_published_at` on draft-editable updates and blocks
       any reset to NULL, modification of the marker, or mutation of immutable attrs.
    """
    insp = inspect(target)
    pub_attr_state = insp.attrs.first_published_at
    if not insp.persistent:
        has_assigned_marker = (
            (pub_attr_state.loaded_value is not NO_VALUE and target.first_published_at is not None)
            or any(v is not None for v in pub_attr_state.history.added)
        )
        if has_assigned_marker:
            raise CatalogueImmutabilityError(
                f"{entity_label} cannot be inserted with a pre-assigned first_published_at; "
                "records must be created as drafts and stamped during publication."
            )
        return

    committed_published_at = get_committed_first_published_at(target, executor=executor)
    if committed_published_at is None:
        assigned_pub = (
            pub_attr_state.history.added[0]
            if pub_attr_state.history.added
            else (target.first_published_at if pub_attr_state.loaded_value is not NO_VALUE else None)
        )
        if assigned_pub is not None:
            if not isinstance(assigned_pub, datetime):
                raise TypeError(f"{entity_label}.first_published_at must be a datetime instance or None.")
            _verify_first_publication_authorized(
                target,
                assigned_pub,
                entity_label,
                executor=executor,
            )

    assert_published_immutable_attrs_unchanged(
        target,
        immutable_attrs,
        entity_label,
        executor=executor,
    )
