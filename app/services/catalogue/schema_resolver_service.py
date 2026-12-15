"""
Effective listing schema resolver service for GGX Backend (Phase 3A).

Provides strictly read-only operations for:
  1. `resolve_draft_listing_schema`: Live effective draft resolution for
     administrative preview (combining common fields, platform-specific fields,
     field overrides, base options, Mode A overrides, Mode B additions, active/
     excluded filters, and readiness diagnostics).
  2. `validate_listing_schema_for_publication`: Full publication-readiness
     validation plus deterministic Canonical Snapshot JSON v1 & SHA-256 builder.
  3. `get_published_listing_schema`: Authoritative seller-facing / historical read
     directly from immutable `GamePlatformConfigVersion` snapshots (never
     reconstructed from mutable draft records).

Never mutates ORM state, increments revisions, acquires `FOR UPDATE` locks,
emits audit logs, or commits/rolls back/closes caller-owned Sessions.
"""
import copy
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
import hashlib
import json
import logging
import re
import uuid
from sqlalchemy import RowMapping, and_, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from app.models._catalogue_utils import VALIDATION_ATTRS_BY_TYPE
from app.models.game import Game
from app.models.game_listing_field import (
    FieldScope,
    FieldType,
    GameListingField,
)
from app.models.game_listing_field_option import GameListingFieldOption
from app.models.game_platform import GamePlatform
from app.models.game_platform_config_version import GamePlatformConfigVersion
from app.models.game_platform_field_option_override import (
    GamePlatformFieldOptionOverride,
)
from app.models.game_platform_field_override import GamePlatformFieldOverride
from app.models.platform import Platform
from app.services.catalogue.common import (
    MAX_PER_PAGE,
    coerce_domain_uuid,
    compute_total_pages,
    ensure_utc,
    run_read,
    validate_positive_int,
    validate_required_bool,
    validate_session_arg,
)
from app.services.catalogue.game_platform_service import (
    GamePlatformConflictError,
    GamePlatformNotFoundError,
)

logger = logging.getLogger(__name__)

CANONICAL_SCHEMA_FORMAT_VERSION = 1

OPTION_SOURCE_BASE = 'base_option'
OPTION_SOURCE_INHERITED_OVERRIDE = 'inherited_override'
OPTION_SOURCE_PLATFORM_ADDED = 'platform_added'

_NUMERIC_CANONICAL_QUANTIZER = Decimal('0.0001')


class SchemaResolverServiceError(RuntimeError):
    """Base exception for effective listing schema resolver failures."""


class SchemaResolverValidationError(SchemaResolverServiceError, ValueError):
    """Raised when schema resolver input arguments fail validation."""


class PublishedSchemaNotFoundError(SchemaResolverServiceError):
    """
    Raised when a GamePlatform has not published any configuration version or
    the requested historical version does not exist.
    """


class SchemaResolverPersistenceError(SchemaResolverServiceError):
    """Raised when reading catalogue configuration or snapshots fails unexpectedly."""


@dataclass(frozen=True, slots=True)
class EffectiveValidationRulesDTO:
    """Normalized, type-scoped effective validation constraints for a field."""

    min_length: int | None
    max_length: int | None
    regex_pattern: str | None
    min_value: Decimal | None
    max_value: Decimal | None
    allow_decimal: bool | None
    min_date: date | None
    max_date: date | None
    min_selections: int | None
    max_selections: int | None


@dataclass(frozen=True, slots=True)
class EffectiveOptionDTO:
    """Resolved selectable option representation preserving provenance."""

    id: uuid.UUID
    option_value: str
    option_label: str
    display_order: int
    is_active: bool
    is_excluded: bool
    source: str
    base_option_id: uuid.UUID | None
    override_id: uuid.UUID | None
    base_is_active: bool | None
    override_is_excluded: bool | None
    first_published_at: datetime | None


@dataclass(frozen=True, slots=True)
class EffectiveFieldDTO:
    """Resolved dynamic listing field combining base definition and platform override."""

    id: uuid.UUID
    field_key: str
    field_type: str
    scope: str
    label: str
    help_text: str | None
    placeholder: str | None
    is_required: bool
    is_active: bool
    display_order: int
    field_override_id: uuid.UUID | None
    has_override: bool
    first_published_at: datetime | None
    validation_rules: EffectiveValidationRulesDTO
    options: tuple[EffectiveOptionDTO, ...]


@dataclass(frozen=True, slots=True)
class SchemaValidationIssue:
    """Structured readiness warning or blocking publication validation error."""

    code: str
    severity: str
    message: str
    field_id: uuid.UUID | None = None
    field_key: str | None = None


@dataclass(frozen=True, slots=True)
class EffectiveListingSchema:
    """Complete resolved draft listing schema for a GamePlatform."""

    game_id: uuid.UUID
    game_slug: str
    game_name: str
    game_is_active: bool
    platform_id: uuid.UUID
    platform_slug: str
    platform_name: str
    platform_is_active: bool
    game_platform_id: uuid.UUID
    game_platform_is_active: bool
    draft_revision: int
    published_revision: int | None
    current_config_version: int
    has_unpublished_changes: bool
    include_inactive: bool
    include_excluded: bool
    fields: tuple[EffectiveFieldDTO, ...]
    validation_issues: tuple[SchemaValidationIssue, ...]


@dataclass(frozen=True, slots=True)
class SchemaValidationResult:
    """Publication-readiness result with canonical JSON snapshot and SHA-256 hash."""

    is_valid: bool
    issues: tuple[SchemaValidationIssue, ...]
    effective_schema: EffectiveListingSchema
    canonical_snapshot_dict: dict[str, object] | None
    schema_hash: str | None


@dataclass(frozen=True, slots=True)
class PublishedListingSchema:
    """Immutable published schema retrieved directly from `GamePlatformConfigVersion`."""

    config_version_id: uuid.UUID
    game_platform_id: uuid.UUID
    version_number: int
    draft_revision_at_publish: int
    schema_hash: str
    created_at: datetime
    created_by: uuid.UUID | None
    schema_snapshot: dict[str, object]


@dataclass(frozen=True, slots=True)
class GamePlatformConfigVersionSummary:
    """Lightweight immutable summary of a `GamePlatformConfigVersion` (no snapshot body)."""

    id: uuid.UUID
    game_platform_id: uuid.UUID
    version_number: int
    draft_revision_at_publish: int
    schema_hash: str
    created_at: datetime
    created_by: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class GamePlatformConfigVersionListResult:
    """Paginated immutable query result containing configuration version summaries."""

    items: tuple[GamePlatformConfigVersionSummary, ...]
    total: int
    page: int
    per_page: int
    total_pages: int


@dataclass(frozen=True, slots=True)
class _ResolvedFieldBundle:
    """Internal full-fidelity resolved field + unfiltered options used for validation."""

    dto: EffectiveFieldDTO
    all_options: tuple[EffectiveOptionDTO, ...]
    raw_min_selections: int | None
    raw_max_selections: int | None


def _coerce_resolver_uuid(value: object, *, label: str) -> uuid.UUID:
    return coerce_domain_uuid(
        value,
        label=label,
        error_cls=SchemaResolverValidationError,
    )


def _normalize_decimal(value: Decimal | None) -> Decimal | None:
    if value is None:
        return None
    if isinstance(value, Decimal):
        return value.quantize(_NUMERIC_CANONICAL_QUANTIZER)
    return Decimal(str(value)).quantize(_NUMERIC_CANONICAL_QUANTIZER)


def _resolve_field_validation_rules(
    field_row: RowMapping,
    override_row: RowMapping | None,
) -> tuple[EffectiveValidationRulesDTO, int | None, int | None]:
    """
    Resolve effective typed validation rules for a field row + optional override row,
    preserving raw selection counts separately for single-select validation.
    """
    field_type = field_row['field_type']
    allowed = VALIDATION_ATTRS_BY_TYPE.get(field_type, frozenset())

    def _eff(attr: str):
        if attr not in allowed:
            return None
        if override_row is not None:
            ov_val = override_row[f"{attr}_override"]
            if ov_val is not None:
                return ov_val
        return field_row[attr]

    raw_min_len = _eff('min_length')
    raw_max_len = _eff('max_length')
    raw_regex = _eff('regex_pattern')
    raw_min_val = _normalize_decimal(_eff('min_value'))
    raw_max_val = _normalize_decimal(_eff('max_value'))
    raw_allow_decimal = _eff('allow_decimal')
    raw_min_date = _eff('min_date')
    raw_max_date = _eff('max_date')
    raw_min_sel = _eff('min_selections')
    raw_max_sel = _eff('max_selections')

    eff_allow_decimal: bool | None = None
    if field_type == FieldType.NUMBER:
        # Decision 2: unresolved/NULL allow_decimal resolves to False.
        eff_allow_decimal = bool(raw_allow_decimal) if raw_allow_decimal is not None else False

    eff_min_sel = int(raw_min_sel) if raw_min_sel is not None else None
    eff_max_sel: int | None
    if field_type == FieldType.SELECT:
        # Decision 3: effective max_selections for single-select always resolves to 1.
        eff_max_sel = 1
    elif field_type == FieldType.MULTI_SELECT:
        eff_max_sel = int(raw_max_sel) if raw_max_sel is not None else None
    else:
        eff_max_sel = None

    rules_dto = EffectiveValidationRulesDTO(
        min_length=int(raw_min_len) if raw_min_len is not None else None,
        max_length=int(raw_max_len) if raw_max_len is not None else None,
        regex_pattern=raw_regex,
        min_value=raw_min_val,
        max_value=raw_max_val,
        allow_decimal=eff_allow_decimal,
        min_date=raw_min_date,
        max_date=raw_max_date,
        min_selections=eff_min_sel,
        max_selections=eff_max_sel,
    )
    raw_min_int = int(raw_min_sel) if raw_min_sel is not None else None
    raw_max_int = int(raw_max_sel) if raw_max_sel is not None else None
    return rules_dto, raw_min_int, raw_max_int


def _resolve_options_for_field(
    field_row: RowMapping,
    base_options: list[RowMapping],
    mode_a_by_option_id: dict[uuid.UUID, RowMapping],
    mode_b_list: list[RowMapping],
) -> tuple[EffectiveOptionDTO, ...]:
    if field_row['field_type'] not in FieldType.OPTION_TYPES:
        return ()

    resolved: list[EffectiveOptionDTO] = []
    is_common = field_row['scope'] == FieldScope.GAME

    for base in base_options:
        base_id = base['id']
        mode_a = mode_a_by_option_id.get(base_id) if is_common else None
        if mode_a is not None:
            is_excluded = bool(mode_a['is_excluded'])
            eff_label = (
                mode_a['label_override']
                if mode_a['label_override'] is not None
                else base['option_label']
            )
            eff_order = (
                int(mode_a['display_order_override'])
                if mode_a['display_order_override'] is not None
                else int(base['display_order'])
            )
            source = OPTION_SOURCE_INHERITED_OVERRIDE
            override_id = mode_a['id']
            ov_excluded: bool | None = is_excluded
        else:
            is_excluded = False
            eff_label = base['option_label']
            eff_order = int(base['display_order'])
            source = OPTION_SOURCE_BASE
            override_id = None
            ov_excluded = None

        base_active = bool(base['is_active'])
        eff_active = base_active and not is_excluded
        pub_at = (
            ensure_utc(base['first_published_at'])
            if base['first_published_at'] is not None
            else None
        )
        resolved.append(
            EffectiveOptionDTO(
                id=base_id,
                option_value=base['option_value'],
                option_label=eff_label,
                display_order=eff_order,
                is_active=eff_active,
                is_excluded=is_excluded,
                source=source,
                base_option_id=base_id,
                override_id=override_id,
                base_is_active=base_active,
                override_is_excluded=ov_excluded,
                first_published_at=pub_at,
            )
        )

    if is_common:
        for mode_b in mode_b_list:
            # Decision 6: NULL added_display_order resolves to 0.
            eff_order = (
                int(mode_b['added_display_order'])
                if mode_b['added_display_order'] is not None
                else 0
            )
            pub_at = (
                ensure_utc(mode_b['first_published_at'])
                if mode_b['first_published_at'] is not None
                else None
            )
            resolved.append(
                EffectiveOptionDTO(
                    id=mode_b['id'],
                    option_value=mode_b['added_option_value'] or '',
                    option_label=mode_b['added_option_label'] or '',
                    display_order=eff_order,
                    is_active=bool(mode_b['added_is_active']),
                    is_excluded=False,
                    source=OPTION_SOURCE_PLATFORM_ADDED,
                    base_option_id=None,
                    override_id=mode_b['id'],
                    base_is_active=None,
                    override_is_excluded=None,
                    first_published_at=pub_at,
                )
            )

    resolved.sort(key=lambda opt: (opt.display_order, opt.option_value, opt.id))
    return tuple(resolved)


def _filter_visible_options(
    all_options: tuple[EffectiveOptionDTO, ...],
    *,
    include_inactive: bool,
    include_excluded: bool,
) -> tuple[EffectiveOptionDTO, ...]:
    visible: list[EffectiveOptionDTO] = []
    for opt in all_options:
        if opt.is_excluded:
            if include_excluded and (opt.base_is_active is not False or include_inactive):
                visible.append(opt)
        else:
            if opt.is_active or include_inactive:
                visible.append(opt)
    return tuple(visible)


def _validate_resolved_schema(
    *,
    game_slug: str,
    game_is_active: bool,
    platform_slug: str,
    platform_is_active: bool,
    gp_is_active: bool,
    bundles: list[_ResolvedFieldBundle],
) -> tuple[SchemaValidationIssue, ...]:
    issues: list[SchemaValidationIssue] = []

    # Decision 5: active-status gating on Game, Platform, and GamePlatform.
    if not game_is_active:
        issues.append(
            SchemaValidationIssue(
                code='INACTIVE_GAME',
                severity='error',
                message=f"Game '{game_slug}' is inactive and cannot be published.",
            )
        )
    if not platform_is_active:
        issues.append(
            SchemaValidationIssue(
                code='INACTIVE_PLATFORM',
                severity='error',
                message=f"Platform '{platform_slug}' is inactive and cannot be published.",
            )
        )
    if not gp_is_active:
        issues.append(
            SchemaValidationIssue(
                code='INACTIVE_GAME_PLATFORM',
                severity='error',
                message="GamePlatform association is inactive and cannot be published.",
            )
        )

    active_bundles = [b for b in bundles if b.dto.is_active]

    # Decision 4 (#5): at least one active field is required.
    if not active_bundles:
        issues.append(
            SchemaValidationIssue(
                code='NO_ACTIVE_FIELDS',
                severity='error',
                message="At least one active listing field is required to publish.",
            )
        )

    # Decision 1: case-insensitive duplicate active field_key collision across scopes.
    by_lower_key: dict[str, list[_ResolvedFieldBundle]] = {}
    for b in active_bundles:
        by_lower_key.setdefault(b.dto.field_key.lower(), []).append(b)
    for _, matching in by_lower_key.items():
        if len(matching) > 1:
            colliding_ids = ', '.join(str(item.dto.id) for item in matching)
            for item in matching:
                issues.append(
                    SchemaValidationIssue(
                        code='DUPLICATE_ACTIVE_FIELD_KEY',
                        severity='error',
                        field_id=item.dto.id,
                        field_key=item.dto.field_key,
                        message=(
                            f"Duplicate active field_key '{item.dto.field_key}' across "
                            f"common and platform-specific fields ({colliding_ids})."
                        ),
                    )
                )

    for bundle in bundles:
        f = bundle.dto
        rules = f.validation_rules
        severity = 'error' if f.is_active else 'warning'

        # Defensive rule checks for length, value, date, regex.
        if (
            rules.min_length is not None
            and rules.max_length is not None
            and rules.max_length < rules.min_length
        ):
            issues.append(
                SchemaValidationIssue(
                    code='INVALID_LENGTH_BOUNDS',
                    severity=severity,
                    field_id=f.id,
                    field_key=f.field_key,
                    message=f"Field '{f.field_key}' has max_length < min_length.",
                )
            )
        if (
            rules.min_value is not None
            and rules.max_value is not None
            and rules.max_value < rules.min_value
        ):
            issues.append(
                SchemaValidationIssue(
                    code='INVALID_VALUE_BOUNDS',
                    severity=severity,
                    field_id=f.id,
                    field_key=f.field_key,
                    message=f"Field '{f.field_key}' has max_value < min_value.",
                )
            )
        if (
            rules.min_date is not None
            and rules.max_date is not None
            and rules.max_date < rules.min_date
        ):
            issues.append(
                SchemaValidationIssue(
                    code='INVALID_DATE_BOUNDS',
                    severity=severity,
                    field_id=f.id,
                    field_key=f.field_key,
                    message=f"Field '{f.field_key}' has max_date < min_date.",
                )
            )
        if rules.regex_pattern is not None:
            try:
                re.compile(rules.regex_pattern)
            except re.error as exc:
                issues.append(
                    SchemaValidationIssue(
                        code='INVALID_REGEX_PATTERN',
                        severity=severity,
                        field_id=f.id,
                        field_key=f.field_key,
                        message=f"Field '{f.field_key}' has an invalid regex_pattern: {exc}",
                    )
                )

        if f.field_type not in FieldType.OPTION_TYPES:
            continue

        # Section 6.5: defensive case-insensitive duplicate option_value check across base & Mode B.
        seen_opt_values: dict[str, EffectiveOptionDTO] = {}
        reported_dup_values: set[str] = set()
        for opt in bundle.all_options:
            norm_val = opt.option_value.strip().lower()
            if norm_val in seen_opt_values and norm_val not in reported_dup_values:
                reported_dup_values.add(norm_val)
                issues.append(
                    SchemaValidationIssue(
                        code='DUPLICATE_OPTION_VALUE',
                        severity='error',
                        field_id=f.id,
                        field_key=f.field_key,
                        message=(
                            f"Field '{f.field_key}' has duplicate option_value '{opt.option_value}'."
                        ),
                    )
                )
            else:
                seen_opt_values[norm_val] = opt

        active_opt_count = sum(
            1 for opt in bundle.all_options if opt.is_active and not opt.is_excluded
        )

        # Decision 4: active choice fields must have >= 1 active option; inactive fields warn only.
        if active_opt_count == 0:
            if f.is_active:
                issues.append(
                    SchemaValidationIssue(
                        code='NO_ACTIVE_OPTIONS',
                        severity='error',
                        field_id=f.id,
                        field_key=f.field_key,
                        message=(
                            f"Active choice field '{f.field_key}' ({f.field_type}) "
                            "must have at least one active, non-excluded option."
                        ),
                    )
                )
            else:
                issues.append(
                    SchemaValidationIssue(
                        code='INACTIVE_FIELD_NO_ACTIVE_OPTIONS',
                        severity='warning',
                        field_id=f.id,
                        field_key=f.field_key,
                        message=(
                            f"Inactive choice field '{f.field_key}' ({f.field_type}) "
                            "currently has zero active options."
                        ),
                    )
                )

        # Decision 3: single-select min_selections in (None, 0, 1) and max_selections in (None, 1).
        if f.field_type == FieldType.SELECT:
            if (
                bundle.raw_min_selections is not None
                and bundle.raw_min_selections not in (0, 1)
            ):
                issues.append(
                    SchemaValidationIssue(
                        code='SINGLE_SELECT_INVALID_MIN_SELECTIONS',
                        severity='error',
                        field_id=f.id,
                        field_key=f.field_key,
                        message=(
                            f"Single-select field '{f.field_key}' cannot have "
                            f"min_selections={bundle.raw_min_selections}; allowed: None, 0, or 1."
                        ),
                    )
                )
            if (
                bundle.raw_max_selections is not None
                and bundle.raw_max_selections != 1
            ):
                issues.append(
                    SchemaValidationIssue(
                        code='SINGLE_SELECT_INVALID_MAX_SELECTIONS',
                        severity='error',
                        field_id=f.id,
                        field_key=f.field_key,
                        message=(
                            f"Single-select field '{f.field_key}' cannot have "
                            f"max_selections={bundle.raw_max_selections}; allowed: None or 1."
                        ),
                    )
                )
            if (
                bundle.raw_max_selections is not None
                and bundle.raw_min_selections is not None
                and bundle.raw_max_selections < bundle.raw_min_selections
            ):
                issues.append(
                    SchemaValidationIssue(
                        code='INVALID_SELECTION_BOUNDS',
                        severity=severity,
                        field_id=f.id,
                        field_key=f.field_key,
                        message=f"Field '{f.field_key}' has max_selections < min_selections.",
                    )
                )
        else:
            if (
                bundle.raw_min_selections is not None
                and bundle.raw_max_selections is not None
                and bundle.raw_max_selections < bundle.raw_min_selections
            ):
                issues.append(
                    SchemaValidationIssue(
                        code='INVALID_SELECTION_BOUNDS',
                        severity=severity,
                        field_id=f.id,
                        field_key=f.field_key,
                        message=f"Field '{f.field_key}' has max_selections < min_selections.",
                    )
                )

        if (
            f.is_active
            and rules.min_selections is not None
            and rules.min_selections > active_opt_count
        ):
            issues.append(
                SchemaValidationIssue(
                    code='MIN_SELECTIONS_EXCEEDS_OPTIONS',
                    severity='error',
                    field_id=f.id,
                    field_key=f.field_key,
                    message=(
                        f"Field '{f.field_key}' requires at least {rules.min_selections} "
                        f"selections, but only {active_opt_count} active option(s) exist."
                    ),
                )
            )

    return tuple(issues)


def _load_and_resolve_schema_bundle(
    active_session: Session,
    *,
    game_platform_id: uuid.UUID,
    include_inactive: bool,
    include_excluded: bool,
) -> tuple[EffectiveListingSchema, tuple[SchemaValidationIssue, ...]]:
    """
    Execute bounded Core column queries (at most 5 SQL SELECTs, zero N+1 loops,
    no FOR UPDATE) so caller identity-map dirty state is neither merged nor
    overwritten (Decision 8: persisted/flushed DB state only).
    """
    # Query 1: GamePlatform joined with Game and Platform.
    gp_row = active_session.execute(
        select(
            GamePlatform.id.label('gp_id'),
            GamePlatform.game_id.label('game_id'),
            GamePlatform.platform_id.label('platform_id'),
            GamePlatform.is_active.label('gp_is_active'),
            GamePlatform.draft_revision.label('draft_revision'),
            GamePlatform.published_revision.label('published_revision'),
            GamePlatform.current_config_version.label('current_config_version'),
            Game.slug.label('game_slug'),
            Game.name.label('game_name'),
            Game.is_active.label('game_is_active'),
            Platform.slug.label('platform_slug'),
            Platform.name.label('platform_name'),
            Platform.is_active.label('platform_is_active'),
        )
        .join(Game, GamePlatform.game_id == Game.id)
        .join(Platform, GamePlatform.platform_id == Platform.id)
        .where(GamePlatform.id == game_platform_id)
    ).mappings().one_or_none()
    if gp_row is None:
        raise GamePlatformNotFoundError("GamePlatform was not found.")

    gp_id = gp_row['gp_id']
    game_id = gp_row['game_id']

    # Query 2: All applicable common and platform-specific fields for gp.
    fields = list(
        active_session.execute(
            select(
                GameListingField.id,
                GameListingField.scope,
                GameListingField.field_key,
                GameListingField.field_type,
                GameListingField.label,
                GameListingField.help_text,
                GameListingField.placeholder,
                GameListingField.is_required,
                GameListingField.is_active,
                GameListingField.display_order,
                GameListingField.min_length,
                GameListingField.max_length,
                GameListingField.regex_pattern,
                GameListingField.min_value,
                GameListingField.max_value,
                GameListingField.allow_decimal,
                GameListingField.min_date,
                GameListingField.max_date,
                GameListingField.min_selections,
                GameListingField.max_selections,
                GameListingField.first_published_at,
            ).where(
                GameListingField.game_id == game_id,
                or_(
                    and_(
                        GameListingField.scope == FieldScope.GAME,
                        GameListingField.game_platform_id.is_(None),
                    ),
                    and_(
                        GameListingField.scope == FieldScope.GAME_PLATFORM,
                        GameListingField.game_platform_id == gp_id,
                    ),
                ),
            )
        ).mappings().all()
    )

    common_field_ids = [f['id'] for f in fields if f['scope'] == FieldScope.GAME]
    option_field_ids = [
        f['id'] for f in fields if f['field_type'] in FieldType.OPTION_TYPES
    ]
    common_option_field_ids = [
        f['id']
        for f in fields
        if f['scope'] == FieldScope.GAME and f['field_type'] in FieldType.OPTION_TYPES
    ]

    # Query 3: Common field overrides (skip if no common fields exist).
    field_overrides_by_field_id: dict[uuid.UUID, RowMapping] = {}
    if common_field_ids:
        field_overrides = list(
            active_session.execute(
                select(
                    GamePlatformFieldOverride.id,
                    GamePlatformFieldOverride.field_id,
                    GamePlatformFieldOverride.label_override,
                    GamePlatformFieldOverride.help_text_override,
                    GamePlatformFieldOverride.clear_help_text,
                    GamePlatformFieldOverride.placeholder_override,
                    GamePlatformFieldOverride.clear_placeholder,
                    GamePlatformFieldOverride.is_required_override,
                    GamePlatformFieldOverride.is_active_override,
                    GamePlatformFieldOverride.display_order_override,
                    GamePlatformFieldOverride.min_length_override,
                    GamePlatformFieldOverride.max_length_override,
                    GamePlatformFieldOverride.regex_pattern_override,
                    GamePlatformFieldOverride.min_value_override,
                    GamePlatformFieldOverride.max_value_override,
                    GamePlatformFieldOverride.allow_decimal_override,
                    GamePlatformFieldOverride.min_date_override,
                    GamePlatformFieldOverride.max_date_override,
                    GamePlatformFieldOverride.min_selections_override,
                    GamePlatformFieldOverride.max_selections_override,
                ).where(
                    GamePlatformFieldOverride.game_platform_id == gp_id
                )
            ).mappings().all()
        )
        for fov in field_overrides:
            field_overrides_by_field_id[fov['field_id']] = fov

    # Query 4: Options for all option-capable fields (skip if none).
    base_options_by_field_id: dict[uuid.UUID, list[RowMapping]] = {}
    if option_field_ids:
        options = list(
            active_session.execute(
                select(
                    GameListingFieldOption.id,
                    GameListingFieldOption.field_id,
                    GameListingFieldOption.option_value,
                    GameListingFieldOption.option_label,
                    GameListingFieldOption.display_order,
                    GameListingFieldOption.is_active,
                    GameListingFieldOption.first_published_at,
                ).where(
                    GameListingFieldOption.field_id.in_(option_field_ids)
                )
            ).mappings().all()
        )
        for opt in options:
            base_options_by_field_id.setdefault(opt['field_id'], []).append(opt)

    # Query 5: Option overrides & Mode B additions (skip if no common option fields).
    mode_a_by_option_id: dict[uuid.UUID, RowMapping] = {}
    mode_b_by_field_id: dict[uuid.UUID, list[RowMapping]] = {}
    if common_option_field_ids:
        option_overrides = list(
            active_session.execute(
                select(
                    GamePlatformFieldOptionOverride.id,
                    GamePlatformFieldOptionOverride.field_id,
                    GamePlatformFieldOptionOverride.option_id,
                    GamePlatformFieldOptionOverride.is_excluded,
                    GamePlatformFieldOptionOverride.label_override,
                    GamePlatformFieldOptionOverride.display_order_override,
                    GamePlatformFieldOptionOverride.added_option_value,
                    GamePlatformFieldOptionOverride.added_option_label,
                    GamePlatformFieldOptionOverride.added_display_order,
                    GamePlatformFieldOptionOverride.added_is_active,
                    GamePlatformFieldOptionOverride.first_published_at,
                ).where(
                    GamePlatformFieldOptionOverride.game_platform_id == gp_id
                )
            ).mappings().all()
        )
        for oov in option_overrides:
            if oov['option_id'] is not None:
                mode_a_by_option_id[oov['option_id']] = oov
            else:
                mode_b_by_field_id.setdefault(oov['field_id'], []).append(oov)

    # Assemble unfiltered field bundles first for validation, then sort deterministically.
    bundles: list[_ResolvedFieldBundle] = []
    for field in fields:
        field_id = field['id']
        ov = (
            field_overrides_by_field_id.get(field_id)
            if field['scope'] == FieldScope.GAME
            else None
        )
        eff_label = (
            ov['label_override']
            if (ov is not None and ov['label_override'] is not None)
            else field['label']
        )
        if ov is not None and ov['clear_help_text']:
            eff_help_text = None
        elif ov is not None and ov['help_text_override'] is not None:
            eff_help_text = ov['help_text_override']
        else:
            eff_help_text = field['help_text']

        if ov is not None and ov['clear_placeholder']:
            eff_placeholder = None
        elif ov is not None and ov['placeholder_override'] is not None:
            eff_placeholder = ov['placeholder_override']
        else:
            eff_placeholder = field['placeholder']

        eff_required = (
            bool(ov['is_required_override'])
            if (ov is not None and ov['is_required_override'] is not None)
            else bool(field['is_required'])
        )
        eff_active = (
            bool(ov['is_active_override'])
            if (ov is not None and ov['is_active_override'] is not None)
            else bool(field['is_active'])
        )
        eff_display_order = (
            int(ov['display_order_override'])
            if (ov is not None and ov['display_order_override'] is not None)
            else int(field['display_order'])
        )
        rules_dto, raw_min_sel, raw_max_sel = _resolve_field_validation_rules(
            field, ov
        )
        all_options = _resolve_options_for_field(
            field,
            base_options_by_field_id.get(field_id, []),
            mode_a_by_option_id,
            mode_b_by_field_id.get(field_id, []),
        )
        visible_options = _filter_visible_options(
            all_options,
            include_inactive=include_inactive,
            include_excluded=include_excluded,
        )
        pub_at = (
            ensure_utc(field['first_published_at'])
            if field['first_published_at'] is not None
            else None
        )
        field_dto = EffectiveFieldDTO(
            id=field_id,
            field_key=field['field_key'],
            field_type=field['field_type'],
            scope=field['scope'],
            label=eff_label,
            help_text=eff_help_text,
            placeholder=eff_placeholder,
            is_required=eff_required,
            is_active=eff_active,
            display_order=eff_display_order,
            field_override_id=ov['id'] if ov is not None else None,
            has_override=ov is not None,
            first_published_at=pub_at,
            validation_rules=rules_dto,
            options=visible_options,
        )
        bundles.append(
            _ResolvedFieldBundle(
                dto=field_dto,
                all_options=all_options,
                raw_min_selections=raw_min_sel,
                raw_max_selections=raw_max_sel,
            )
        )

    bundles.sort(key=lambda b: (b.dto.display_order, b.dto.field_key, b.dto.id))
    issues = _validate_resolved_schema(
        game_slug=gp_row['game_slug'],
        game_is_active=bool(gp_row['game_is_active']),
        platform_slug=gp_row['platform_slug'],
        platform_is_active=bool(gp_row['platform_is_active']),
        gp_is_active=bool(gp_row['gp_is_active']),
        bundles=bundles,
    )

    visible_fields = tuple(
        b.dto
        for b in bundles
        if b.dto.is_active or include_inactive
    )

    published_rev = (
        int(gp_row['published_revision'])
        if gp_row['published_revision'] is not None
        else None
    )
    has_unpublished = (
        published_rev is None or int(gp_row['draft_revision']) != published_rev
    )
    schema = EffectiveListingSchema(
        game_id=game_id,
        game_slug=gp_row['game_slug'],
        game_name=gp_row['game_name'],
        game_is_active=bool(gp_row['game_is_active']),
        platform_id=gp_row['platform_id'],
        platform_slug=gp_row['platform_slug'],
        platform_name=gp_row['platform_name'],
        platform_is_active=bool(gp_row['platform_is_active']),
        game_platform_id=gp_id,
        game_platform_is_active=bool(gp_row['gp_is_active']),
        draft_revision=int(gp_row['draft_revision']),
        published_revision=published_rev,
        current_config_version=int(gp_row['current_config_version']),
        has_unpublished_changes=has_unpublished,
        include_inactive=include_inactive,
        include_excluded=include_excluded,
        fields=visible_fields,
        validation_issues=issues,
    )
    return schema, issues


def build_canonical_snapshot_and_hash(
    effective_schema: EffectiveListingSchema,
) -> tuple[dict[str, object], str]:
    """
    Build the approved Canonical Snapshot JSON v1 dictionary and its
    deterministic SHA-256 hex digest from an already-validated active schema.

    Volatile publication metadata (`version_number`, `draft_revision_at_publish`,
    timestamps) is excluded so functionally unchanged schemas yield identical
    hashes across versions.
    """
    canonical_fields: list[dict[str, object]] = []
    sorted_active_fields = sorted(
        (f for f in effective_schema.fields if f.is_active),
        key=lambda f: (f.display_order, f.field_key, f.id),
    )

    for field in sorted_active_fields:
        rules = field.validation_rules
        rules_dict: dict[str, object] = {
            'min_length': rules.min_length,
            'max_length': rules.max_length,
            'regex_pattern': rules.regex_pattern,
            'min_value': (
                str(rules.min_value.quantize(_NUMERIC_CANONICAL_QUANTIZER))
                if rules.min_value is not None
                else None
            ),
            'max_value': (
                str(rules.max_value.quantize(_NUMERIC_CANONICAL_QUANTIZER))
                if rules.max_value is not None
                else None
            ),
            'allow_decimal': rules.allow_decimal,
            'min_date': rules.min_date.isoformat() if rules.min_date is not None else None,
            'max_date': rules.max_date.isoformat() if rules.max_date is not None else None,
            'min_selections': rules.min_selections,
            'max_selections': rules.max_selections,
        }

        sorted_active_options = sorted(
            (opt for opt in field.options if opt.is_active and not opt.is_excluded),
            key=lambda opt: (opt.display_order, opt.option_value, opt.id),
        )
        canonical_options = [
            {
                'id': str(opt.id),
                'option_value': opt.option_value,
                'option_label': opt.option_label,
                'display_order': int(opt.display_order),
                'source': opt.source,
                'base_option_id': (
                    str(opt.base_option_id) if opt.base_option_id is not None else None
                ),
                'override_id': (
                    str(opt.override_id) if opt.override_id is not None else None
                ),
            }
            for opt in sorted_active_options
        ]

        canonical_fields.append(
            {
                'id': str(field.id),
                'field_key': field.field_key,
                'label': field.label,
                'field_type': field.field_type,
                'scope': field.scope,
                'help_text': field.help_text,
                'placeholder': field.placeholder,
                'is_required': bool(field.is_required),
                'display_order': int(field.display_order),
                'field_override_id': (
                    str(field.field_override_id)
                    if field.field_override_id is not None
                    else None
                ),
                'validation_rules': rules_dict,
                'options': canonical_options,
            }
        )

    snapshot_dict: dict[str, object] = {
        'schema_format_version': CANONICAL_SCHEMA_FORMAT_VERSION,
        'game': {
            'id': str(effective_schema.game_id),
            'slug': effective_schema.game_slug,
            'name': effective_schema.game_name,
        },
        'platform': {
            'id': str(effective_schema.platform_id),
            'slug': effective_schema.platform_slug,
            'name': effective_schema.platform_name,
        },
        'game_platform_id': str(effective_schema.game_platform_id),
        'fields': canonical_fields,
    }

    serialized_bytes = json.dumps(
        snapshot_dict,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=True,
    ).encode('utf-8')
    schema_hash = hashlib.sha256(serialized_bytes).hexdigest()
    return snapshot_dict, schema_hash


def resolve_draft_listing_schema(
    game_platform_id: uuid.UUID | str,
    *,
    include_inactive: bool = False,
    include_excluded: bool = False,
    session: Session | None = None,
) -> EffectiveListingSchema:
    """
    Resolve the live persisted draft listing schema for a `GamePlatform` for
    administrative preview without mutating ORM state, revisions, or audit logs.

    Caller-owned sessions operate on persisted/flushed DB state only under
    `no_autoflush`; uncommitted in-memory `new`/`dirty`/`deleted` state is neither
    autoflushed nor merged.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_resolver_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    validated_include_inactive = validate_required_bool(
        include_inactive,
        field_name='include_inactive',
        error_cls=SchemaResolverValidationError,
    )
    validated_include_excluded = validate_required_bool(
        include_excluded,
        field_name='include_excluded',
        error_cls=SchemaResolverValidationError,
    )

    def _resolve(active_session: Session) -> EffectiveListingSchema:
        schema, _ = _load_and_resolve_schema_bundle(
            active_session,
            game_platform_id=coerced_gp_id,
            include_inactive=validated_include_inactive,
            include_excluded=validated_include_excluded,
        )
        return schema

    try:
        return run_read(session, _resolve)
    except (SchemaResolverServiceError, GamePlatformNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Draft listing schema resolution failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise SchemaResolverPersistenceError(
            "Could not resolve draft listing schema due to a database error."
        ) from exc


def validate_listing_schema_for_publication(
    game_platform_id: uuid.UUID | str,
    *,
    session: Session | None = None,
) -> SchemaValidationResult:
    """
    Validate the complete effective draft schema for publication readiness and,
    when valid, produce the canonical JSON v1 snapshot and SHA-256 hash.

    This operation is strictly read-only and performs no publication writes.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_resolver_uuid(
        game_platform_id,
        label='game_platform_id',
    )

    def _validate(active_session: Session) -> SchemaValidationResult:
        effective_schema, issues = _load_and_resolve_schema_bundle(
            active_session,
            game_platform_id=coerced_gp_id,
            include_inactive=False,
            include_excluded=False,
        )
        is_valid = not any(issue.severity == 'error' for issue in issues)
        canonical_snapshot: dict[str, object] | None = None
        schema_hash: str | None = None
        if is_valid:
            canonical_snapshot, schema_hash = build_canonical_snapshot_and_hash(
                effective_schema
            )
        return SchemaValidationResult(
            is_valid=is_valid,
            issues=issues,
            effective_schema=effective_schema,
            canonical_snapshot_dict=canonical_snapshot,
            schema_hash=schema_hash,
        )

    try:
        return run_read(session, _validate)
    except (SchemaResolverServiceError, GamePlatformNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Publication schema validation failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise SchemaResolverPersistenceError(
            "Could not validate listing schema for publication due to a database error."
        ) from exc


def get_published_listing_schema(
    game_platform_id: uuid.UUID | str,
    *,
    version_number: int | None = None,
    session: Session | None = None,
    allow_inactive_entities: bool = False,
) -> PublishedListingSchema:
    """
    Retrieve an immutable published schema snapshot directly from
    `GamePlatformConfigVersion`. Never reads or reconstructs from live draft
    field, override, or option tables.

    By default (seller-facing reads), requires `Game`, `Platform`, and `GamePlatform`
    all to be active (`is_active=True`). Caller-authorized administrative historical
    inspection may opt in via `allow_inactive_entities=True`.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_resolver_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    validated_version: int | None = None
    if version_number is not None:
        validated_version = validate_positive_int(
            version_number,
            field_name='version_number',
            minimum=1,
            error_cls=SchemaResolverValidationError,
        )
    validated_allow_inactive = validate_required_bool(
        allow_inactive_entities,
        field_name='allow_inactive_entities',
        error_cls=SchemaResolverValidationError,
    )

    def _get_published(active_session: Session) -> PublishedListingSchema:
        gp_row = active_session.execute(
            select(
                GamePlatform.id.label('gp_id'),
                GamePlatform.is_active.label('gp_is_active'),
                GamePlatform.current_config_version.label('current_config_version'),
                Game.slug.label('game_slug'),
                Game.is_active.label('game_is_active'),
                Platform.slug.label('platform_slug'),
                Platform.is_active.label('platform_is_active'),
            )
            .join(Game, GamePlatform.game_id == Game.id)
            .join(Platform, GamePlatform.platform_id == Platform.id)
            .where(GamePlatform.id == coerced_gp_id)
        ).mappings().one_or_none()
        if gp_row is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        if validated_version is None and int(gp_row['current_config_version']) == 0:
            raise PublishedSchemaNotFoundError(
                "No published configuration version exists for this game-platform."
            )

        if not validated_allow_inactive:
            if not bool(gp_row['game_is_active']):
                raise GamePlatformConflictError(
                    f"Published schema is unavailable because game '{gp_row['game_slug']}' is inactive."
                )
            if not bool(gp_row['platform_is_active']):
                raise GamePlatformConflictError(
                    f"Published schema is unavailable because platform '{gp_row['platform_slug']}' is inactive."
                )
            if not bool(gp_row['gp_is_active']):
                raise GamePlatformConflictError(
                    "Published schema is unavailable because the game-platform association is inactive."
                )

        target_version = (
            validated_version
            if validated_version is not None
            else int(gp_row['current_config_version'])
        )
        cfg = active_session.execute(
            select(
                GamePlatformConfigVersion.id,
                GamePlatformConfigVersion.game_platform_id,
                GamePlatformConfigVersion.version_number,
                GamePlatformConfigVersion.draft_revision_at_publish,
                GamePlatformConfigVersion.schema_hash,
                GamePlatformConfigVersion.created_at,
                GamePlatformConfigVersion.created_by,
                GamePlatformConfigVersion.schema_snapshot,
            ).where(
                GamePlatformConfigVersion.game_platform_id == gp_row['gp_id'],
                GamePlatformConfigVersion.version_number == target_version,
            )
        ).mappings().one_or_none()
        if cfg is None:
            raise PublishedSchemaNotFoundError(
                f"Published configuration version {target_version} was not found."
            )

        return PublishedListingSchema(
            config_version_id=cfg['id'],
            game_platform_id=cfg['game_platform_id'],
            version_number=int(cfg['version_number']),
            draft_revision_at_publish=int(cfg['draft_revision_at_publish']),
            schema_hash=cfg['schema_hash'],
            created_at=ensure_utc(cfg['created_at']),
            created_by=cfg['created_by'],
            schema_snapshot=copy.deepcopy(cfg['schema_snapshot']),
        )

    try:
        return run_read(session, _get_published)
    except (
        SchemaResolverServiceError,
        GamePlatformNotFoundError,
        GamePlatformConflictError,
    ):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Published listing schema lookup failed due to a database error "
            "(game_platform_id=%s, version_number=%s, error=%s).",
            coerced_gp_id,
            validated_version,
            type(exc).__name__,
        )
        raise SchemaResolverPersistenceError(
            "Could not load published listing schema due to a database error."
        ) from exc


def list_game_platform_config_versions(
    game_platform_id: uuid.UUID | str,
    *,
    page: int = 1,
    per_page: int = 20,
    session: Session | None = None,
) -> GamePlatformConfigVersionListResult:
    """
    List paginated configuration version history summaries for one `GamePlatform`,
    ordered deterministically by `version_number DESC, id DESC`, without loading or
    returning full `schema_snapshot` payloads.
    """
    validate_session_arg(session)
    coerced_gp_id = _coerce_resolver_uuid(
        game_platform_id,
        label='game_platform_id',
    )
    validated_page = validate_positive_int(
        page,
        field_name='page',
        minimum=1,
        error_cls=SchemaResolverValidationError,
    )
    validated_per_page = validate_positive_int(
        per_page,
        field_name='per_page',
        minimum=1,
        maximum=MAX_PER_PAGE,
        error_cls=SchemaResolverValidationError,
    )

    def _list(active_session: Session) -> GamePlatformConfigVersionListResult:
        gp_exists = active_session.execute(
            select(GamePlatform.id).where(GamePlatform.id == coerced_gp_id)
        ).scalar_one_or_none()
        if gp_exists is None:
            raise GamePlatformNotFoundError("GamePlatform was not found.")

        total = int(
            active_session.execute(
                select(func.count(GamePlatformConfigVersion.id)).where(
                    GamePlatformConfigVersion.game_platform_id == coerced_gp_id
                )
            ).scalar_one()
        )
        rows = active_session.execute(
            select(
                GamePlatformConfigVersion.id,
                GamePlatformConfigVersion.game_platform_id,
                GamePlatformConfigVersion.version_number,
                GamePlatformConfigVersion.draft_revision_at_publish,
                GamePlatformConfigVersion.schema_hash,
                GamePlatformConfigVersion.created_at,
                GamePlatformConfigVersion.created_by,
            )
            .where(GamePlatformConfigVersion.game_platform_id == coerced_gp_id)
            .order_by(
                GamePlatformConfigVersion.version_number.desc(),
                GamePlatformConfigVersion.id.desc(),
            )
            .offset((validated_page - 1) * validated_per_page)
            .limit(validated_per_page)
        ).mappings().all()

        items = tuple(
            GamePlatformConfigVersionSummary(
                id=row['id'],
                game_platform_id=row['game_platform_id'],
                version_number=int(row['version_number']),
                draft_revision_at_publish=int(row['draft_revision_at_publish']),
                schema_hash=row['schema_hash'],
                created_at=ensure_utc(row['created_at']),
                created_by=row['created_by'],
            )
            for row in rows
        )
        return GamePlatformConfigVersionListResult(
            items=items,
            total=total,
            page=validated_page,
            per_page=validated_per_page,
            total_pages=compute_total_pages(total, validated_per_page),
        )

    try:
        return run_read(session, _list)
    except (SchemaResolverServiceError, GamePlatformNotFoundError):
        raise
    except SQLAlchemyError as exc:
        logger.error(
            "Configuration version history listing failed due to a database error "
            "(game_platform_id=%s, error=%s).",
            coerced_gp_id,
            type(exc).__name__,
        )
        raise SchemaResolverPersistenceError(
            "Could not list configuration version history due to a database error."
        ) from exc
