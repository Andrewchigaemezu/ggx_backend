"""add phase 3a catalogue tables

Revision ID: d8b4e2a19f03
Revises: c7a1f3e9b402
Create Date: 2026-12-08 13:20:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


# revision identifiers, used by Alembic.
revision = 'd8b4e2a19f03'
down_revision = 'c7a1f3e9b402'
branch_labels = None
depends_on = None


_JSON_PAYLOAD_TYPE = sa.JSON().with_variant(
    postgresql.JSONB(astext_type=sa.Text()),
    'postgresql',
)

_CONFIG_VERSION_IMMUTABILITY_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION prevent_config_version_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'game_platform_config_versions is immutable; DELETE operations are prohibited.';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Allow PostgreSQL ON DELETE SET NULL when the creating user row has been deleted,
        -- provided no other snapshot columns are modified.
        IF OLD.created_by IS NOT NULL
           AND NEW.created_by IS NULL
           AND NEW.id = OLD.id
           AND NEW.game_platform_id = OLD.game_platform_id
           AND NEW.version_number = OLD.version_number
           AND NEW.draft_revision_at_publish = OLD.draft_revision_at_publish
           AND NEW.schema_snapshot IS NOT DISTINCT FROM OLD.schema_snapshot
           AND NEW.schema_hash = OLD.schema_hash
           AND NEW.created_at = OLD.created_at
           AND NOT EXISTS (
               SELECT 1 FROM users WHERE id = OLD.created_by
           ) THEN
            RETURN NEW;
        END IF;

        RAISE EXCEPTION 'game_platform_config_versions is immutable; UPDATE operations are prohibited.';
    END IF;

    RETURN NULL;
END;
$$;
"""

_CONFIG_VERSION_IMMUTABILITY_TRIGGER_SQL = """
CREATE TRIGGER trg_game_platform_config_versions_prevent_mutation
BEFORE UPDATE OR DELETE ON game_platform_config_versions
FOR EACH ROW
EXECUTE FUNCTION prevent_config_version_mutation();
"""


def upgrade():
    # 1. games
    op.create_table(
        'games',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('slug', sa.String(length=100), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('icon_url', sa.Text(), nullable=True),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('display_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint('length(trim(name)) > 0', name='ck_games_name_not_empty'),
        sa.CheckConstraint('length(trim(slug)) > 0', name='ck_games_slug_not_empty'),
        sa.CheckConstraint('display_order >= 0', name='ck_games_display_order_non_negative'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('uq_games_name_lower', 'games', [sa.literal_column('lower(name)')], unique=True)
    op.create_index('uq_games_slug_lower', 'games', [sa.literal_column('lower(slug)')], unique=True)
    op.create_index('idx_games_active_order', 'games', ['is_active', 'display_order'], unique=False)

    # 2. platforms
    op.create_table(
        'platforms',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('slug', sa.String(length=64), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('display_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint('length(trim(name)) > 0', name='ck_platforms_name_not_empty'),
        sa.CheckConstraint('length(trim(slug)) > 0', name='ck_platforms_slug_not_empty'),
        sa.CheckConstraint('display_order >= 0', name='ck_platforms_display_order_non_negative'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('uq_platforms_name_lower', 'platforms', [sa.literal_column('lower(name)')], unique=True)
    op.create_index('uq_platforms_slug_lower', 'platforms', [sa.literal_column('lower(slug)')], unique=True)
    op.create_index('idx_platforms_active_order', 'platforms', ['is_active', 'display_order'], unique=False)

    # 3. game_platforms
    op.create_table(
        'game_platforms',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('game_id', sa.Uuid(), nullable=False),
        sa.Column('platform_id', sa.Uuid(), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('display_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column('current_config_version', sa.Integer(), server_default='0', nullable=False),
        sa.Column('draft_revision', sa.Integer(), server_default='1', nullable=False),
        sa.Column('published_revision', sa.Integer(), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint('display_order >= 0', name='ck_game_platforms_display_order_non_negative'),
        sa.CheckConstraint(
            'current_config_version >= 0',
            name='ck_game_platforms_config_version_non_negative',
        ),
        sa.CheckConstraint('draft_revision >= 1', name='ck_game_platforms_draft_revision_positive'),
        sa.CheckConstraint(
            'published_revision IS NULL OR (published_revision >= 1 AND published_revision <= draft_revision)',
            name='ck_game_platforms_published_revision_valid',
        ),
        sa.ForeignKeyConstraint(
            ['game_id'],
            ['games.id'],
            name='fk_game_platforms_game_id_games',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['platform_id'],
            ['platforms.id'],
            name='fk_game_platforms_platform_id_platforms',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('game_id', 'platform_id', name='uq_game_platforms_game_id_platform_id'),
        sa.UniqueConstraint('id', 'game_id', name='uq_game_platforms_id_game_id'),
    )
    op.create_index('idx_game_platforms_platform_id', 'game_platforms', ['platform_id'], unique=False)
    op.create_index(
        'idx_game_platforms_game_active_order',
        'game_platforms',
        ['game_id', 'is_active', 'display_order'],
        unique=False,
    )

    # 4. game_listing_fields
    op.create_table(
        'game_listing_fields',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('game_id', sa.Uuid(), nullable=False),
        sa.Column('game_platform_id', sa.Uuid(), nullable=True),
        sa.Column('scope', sa.String(length=20), server_default='game', nullable=False),
        sa.Column('field_key', sa.String(length=64), nullable=False),
        sa.Column('label', sa.String(length=120), nullable=False),
        sa.Column('field_type', sa.String(length=20), nullable=False),
        sa.Column('help_text', sa.Text(), nullable=True),
        sa.Column('placeholder', sa.String(length=160), nullable=True),
        sa.Column('is_required', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('display_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column('min_length', sa.Integer(), nullable=True),
        sa.Column('max_length', sa.Integer(), nullable=True),
        sa.Column('regex_pattern', sa.String(length=255), nullable=True),
        sa.Column('min_value', sa.Numeric(precision=18, scale=4), nullable=True),
        sa.Column('max_value', sa.Numeric(precision=18, scale=4), nullable=True),
        sa.Column('allow_decimal', sa.Boolean(), nullable=True),
        sa.Column('min_date', sa.Date(), nullable=True),
        sa.Column('max_date', sa.Date(), nullable=True),
        sa.Column('min_selections', sa.Integer(), nullable=True),
        sa.Column('max_selections', sa.Integer(), nullable=True),
        sa.Column('first_published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("scope IN ('game', 'game_platform')", name='ck_glf_scope_valid'),
        sa.CheckConstraint(
            "(scope = 'game' AND game_platform_id IS NULL) "
            "OR (scope = 'game_platform' AND game_platform_id IS NOT NULL)",
            name='ck_glf_scope_matches_platform',
        ),
        sa.CheckConstraint('length(trim(field_key)) > 0', name='ck_glf_key_not_empty'),
        sa.CheckConstraint('length(trim(label)) > 0', name='ck_glf_label_not_empty'),
        sa.CheckConstraint(
            "field_type IN ('text', 'long_text', 'number', 'select', 'multi_select', 'boolean', 'date')",
            name='ck_glf_field_type_valid',
        ),
        sa.CheckConstraint('display_order >= 0', name='ck_glf_display_order_non_negative'),
        sa.CheckConstraint(
            '(min_length IS NULL OR min_length >= 0) '
            'AND (max_length IS NULL OR max_length >= 1) '
            'AND (min_length IS NULL OR max_length IS NULL OR max_length >= min_length)',
            name='ck_glf_length_bounds_valid',
        ),
        sa.CheckConstraint(
            'min_value IS NULL OR max_value IS NULL OR max_value >= min_value',
            name='ck_glf_value_bounds_valid',
        ),
        sa.CheckConstraint(
            'min_date IS NULL OR max_date IS NULL OR max_date >= min_date',
            name='ck_glf_date_bounds_valid',
        ),
        sa.CheckConstraint(
            '(min_selections IS NULL OR min_selections >= 0) '
            'AND (max_selections IS NULL OR max_selections >= 1) '
            'AND (min_selections IS NULL OR max_selections IS NULL OR max_selections >= min_selections)',
            name='ck_glf_selection_bounds_valid',
        ),
        sa.CheckConstraint(
            '('
            "field_type IN ('text', 'long_text') "
            'AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL '
            'AND min_date IS NULL AND max_date IS NULL '
            'AND min_selections IS NULL AND max_selections IS NULL'
            ') OR ('
            "field_type = 'number' "
            'AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL '
            'AND min_date IS NULL AND max_date IS NULL '
            'AND min_selections IS NULL AND max_selections IS NULL'
            ') OR ('
            "field_type = 'date' "
            'AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL '
            'AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL '
            'AND min_selections IS NULL AND max_selections IS NULL'
            ') OR ('
            "field_type IN ('select', 'multi_select') "
            'AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL '
            'AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL '
            'AND min_date IS NULL AND max_date IS NULL'
            ') OR ('
            "field_type = 'boolean' "
            'AND min_length IS NULL AND max_length IS NULL AND regex_pattern IS NULL '
            'AND min_value IS NULL AND max_value IS NULL AND allow_decimal IS NULL '
            'AND min_date IS NULL AND max_date IS NULL '
            'AND min_selections IS NULL AND max_selections IS NULL'
            ')',
            name='ck_glf_validation_rules_match_type',
        ),
        sa.ForeignKeyConstraint(
            ['game_id'],
            ['games.id'],
            name='fk_glf_game_id_games',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['game_platform_id', 'game_id'],
            ['game_platforms.id', 'game_platforms.game_id'],
            name='fk_glf_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('id', 'game_id', 'scope', name='uq_glf_id_game_id_scope'),
    )
    op.create_index(
        'uq_glf_game_field_key_lower',
        'game_listing_fields',
        ['game_id', sa.literal_column('lower(field_key)')],
        unique=True,
        postgresql_where=sa.text('game_platform_id IS NULL'),
        sqlite_where=sa.text('game_platform_id IS NULL'),
    )
    op.create_index(
        'uq_glf_gp_field_key_lower',
        'game_listing_fields',
        ['game_platform_id', sa.literal_column('lower(field_key)')],
        unique=True,
        postgresql_where=sa.text('game_platform_id IS NOT NULL'),
        sqlite_where=sa.text('game_platform_id IS NOT NULL'),
    )
    op.create_index(
        'idx_glf_game_scope_order',
        'game_listing_fields',
        ['game_id', 'scope', 'display_order'],
        unique=False,
    )
    op.create_index(
        'idx_glf_gp_order',
        'game_listing_fields',
        ['game_platform_id', 'display_order'],
        unique=False,
    )

    # 5. game_listing_field_options
    op.create_table(
        'game_listing_field_options',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('field_id', sa.Uuid(), nullable=False),
        sa.Column('option_value', sa.String(length=64), nullable=False),
        sa.Column('option_label', sa.String(length=120), nullable=False),
        sa.Column('display_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column('is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('first_published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint('length(trim(option_value)) > 0', name='ck_glfo_value_not_empty'),
        sa.CheckConstraint('length(trim(option_label)) > 0', name='ck_glfo_label_not_empty'),
        sa.CheckConstraint('display_order >= 0', name='ck_glfo_display_order_non_negative'),
        sa.ForeignKeyConstraint(
            ['field_id'],
            ['game_listing_fields.id'],
            name='fk_glfo_field_id_fields',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('id', 'field_id', name='uq_glfo_id_field_id'),
    )
    op.create_index(
        'uq_glfo_field_id_value_lower',
        'game_listing_field_options',
        ['field_id', sa.literal_column('lower(option_value)')],
        unique=True,
    )
    op.create_index(
        'idx_glfo_field_active_order',
        'game_listing_field_options',
        ['field_id', 'is_active', 'display_order'],
        unique=False,
    )

    # 6. game_platform_field_overrides
    op.create_table(
        'game_platform_field_overrides',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('game_id', sa.Uuid(), nullable=False),
        sa.Column('game_platform_id', sa.Uuid(), nullable=False),
        sa.Column('field_id', sa.Uuid(), nullable=False),
        sa.Column('parent_scope', sa.String(length=20), server_default='game', nullable=False),
        sa.Column('label_override', sa.String(length=120), nullable=True),
        sa.Column('help_text_override', sa.Text(), nullable=True),
        sa.Column('clear_help_text', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('placeholder_override', sa.String(length=160), nullable=True),
        sa.Column('clear_placeholder', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('is_required_override', sa.Boolean(), nullable=True),
        sa.Column('is_active_override', sa.Boolean(), nullable=True),
        sa.Column('display_order_override', sa.Integer(), nullable=True),
        sa.Column('min_length_override', sa.Integer(), nullable=True),
        sa.Column('max_length_override', sa.Integer(), nullable=True),
        sa.Column('regex_pattern_override', sa.String(length=255), nullable=True),
        sa.Column('min_value_override', sa.Numeric(precision=18, scale=4), nullable=True),
        sa.Column('max_value_override', sa.Numeric(precision=18, scale=4), nullable=True),
        sa.Column('allow_decimal_override', sa.Boolean(), nullable=True),
        sa.Column('min_date_override', sa.Date(), nullable=True),
        sa.Column('max_date_override', sa.Date(), nullable=True),
        sa.Column('min_selections_override', sa.Integer(), nullable=True),
        sa.Column('max_selections_override', sa.Integer(), nullable=True),
        sa.Column('first_published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("parent_scope = 'game'", name='ck_gpfo_parent_scope_game'),
        sa.CheckConstraint(
            'label_override IS NULL OR length(trim(label_override)) > 0',
            name='ck_gpfo_label_not_empty',
        ),
        sa.CheckConstraint(
            'display_order_override IS NULL OR display_order_override >= 0',
            name='ck_gpfo_display_order_non_negative',
        ),
        sa.CheckConstraint(
            'NOT (clear_help_text AND help_text_override IS NOT NULL)',
            name='ck_gpfo_help_text_clear_exclusive',
        ),
        sa.CheckConstraint(
            'NOT (clear_placeholder AND placeholder_override IS NOT NULL)',
            name='ck_gpfo_placeholder_clear_exclusive',
        ),
        sa.CheckConstraint(
            '(min_length_override IS NULL OR min_length_override >= 0) '
            'AND (max_length_override IS NULL OR max_length_override >= 1) '
            'AND (min_length_override IS NULL OR max_length_override IS NULL '
            'OR max_length_override >= min_length_override)',
            name='ck_gpfo_length_bounds_valid',
        ),
        sa.CheckConstraint(
            'min_value_override IS NULL OR max_value_override IS NULL '
            'OR max_value_override >= min_value_override',
            name='ck_gpfo_value_bounds_valid',
        ),
        sa.CheckConstraint(
            'min_date_override IS NULL OR max_date_override IS NULL '
            'OR max_date_override >= min_date_override',
            name='ck_gpfo_date_bounds_valid',
        ),
        sa.CheckConstraint(
            '(min_selections_override IS NULL OR min_selections_override >= 0) '
            'AND (max_selections_override IS NULL OR max_selections_override >= 1) '
            'AND (min_selections_override IS NULL OR max_selections_override IS NULL '
            'OR max_selections_override >= min_selections_override)',
            name='ck_gpfo_selection_bounds_valid',
        ),
        sa.ForeignKeyConstraint(
            ['game_platform_id', 'game_id'],
            ['game_platforms.id', 'game_platforms.game_id'],
            name='fk_gpfo_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['field_id', 'game_id', 'parent_scope'],
            ['game_listing_fields.id', 'game_listing_fields.game_id', 'game_listing_fields.scope'],
            name='fk_gpfo_field_id_game_scope',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('game_platform_id', 'field_id', name='uq_gpfo_gp_id_field_id'),
    )
    op.create_index('idx_gpfo_field_id', 'game_platform_field_overrides', ['field_id'], unique=False)

    # 7. game_platform_field_option_overrides
    op.create_table(
        'game_platform_field_option_overrides',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('game_id', sa.Uuid(), nullable=False),
        sa.Column('game_platform_id', sa.Uuid(), nullable=False),
        sa.Column('field_id', sa.Uuid(), nullable=False),
        sa.Column('parent_scope', sa.String(length=20), server_default='game', nullable=False),
        sa.Column('option_id', sa.Uuid(), nullable=True),
        sa.Column('is_excluded', sa.Boolean(), server_default=sa.text('false'), nullable=False),
        sa.Column('label_override', sa.String(length=120), nullable=True),
        sa.Column('display_order_override', sa.Integer(), nullable=True),
        sa.Column('added_option_value', sa.String(length=64), nullable=True),
        sa.Column('added_option_label', sa.String(length=120), nullable=True),
        sa.Column('added_display_order', sa.Integer(), nullable=True),
        sa.Column('added_is_active', sa.Boolean(), server_default=sa.text('true'), nullable=False),
        sa.Column('first_published_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            'updated_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("parent_scope = 'game'", name='ck_gpfoo_parent_scope_game'),
        sa.CheckConstraint(
            '('
            'option_id IS NOT NULL '
            'AND added_option_value IS NULL '
            'AND added_option_label IS NULL '
            'AND added_display_order IS NULL '
            'AND added_is_active '
            'AND first_published_at IS NULL'
            ') OR ('
            'option_id IS NULL '
            'AND NOT is_excluded '
            'AND label_override IS NULL '
            'AND display_order_override IS NULL '
            'AND added_option_value IS NOT NULL '
            'AND length(trim(added_option_value)) > 0 '
            'AND added_option_label IS NOT NULL '
            'AND length(trim(added_option_label)) > 0'
            ')',
            name='ck_gpfoo_dual_mode_valid',
        ),
        sa.CheckConstraint(
            'label_override IS NULL OR length(trim(label_override)) > 0',
            name='ck_gpfoo_label_override_not_empty',
        ),
        sa.CheckConstraint(
            'display_order_override IS NULL OR display_order_override >= 0',
            name='ck_gpfoo_display_order_non_negative',
        ),
        sa.CheckConstraint(
            'added_display_order IS NULL OR added_display_order >= 0',
            name='ck_gpfoo_added_display_order_non_negative',
        ),
        sa.ForeignKeyConstraint(
            ['game_platform_id', 'game_id'],
            ['game_platforms.id', 'game_platforms.game_id'],
            name='fk_gpfoo_gp_id_game_id',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['field_id', 'game_id', 'parent_scope'],
            ['game_listing_fields.id', 'game_listing_fields.game_id', 'game_listing_fields.scope'],
            name='fk_gpfoo_field_id_game_scope',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['option_id', 'field_id'],
            ['game_listing_field_options.id', 'game_listing_field_options.field_id'],
            name='fk_gpfoo_option_id_field_id',
            ondelete='RESTRICT',
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'uq_gpfoo_gp_option_id',
        'game_platform_field_option_overrides',
        ['game_platform_id', 'option_id'],
        unique=True,
        postgresql_where=sa.text('option_id IS NOT NULL'),
        sqlite_where=sa.text('option_id IS NOT NULL'),
    )
    op.create_index(
        'uq_gpfoo_gp_field_added_value_lower',
        'game_platform_field_option_overrides',
        ['game_platform_id', 'field_id', sa.literal_column('lower(added_option_value)')],
        unique=True,
        postgresql_where=sa.text('option_id IS NULL'),
        sqlite_where=sa.text('option_id IS NULL'),
    )
    op.create_index(
        'idx_gpfoo_gp_field',
        'game_platform_field_option_overrides',
        ['game_platform_id', 'field_id'],
        unique=False,
    )

    # 8. game_platform_config_versions
    op.create_table(
        'game_platform_config_versions',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('game_platform_id', sa.Uuid(), nullable=False),
        sa.Column('version_number', sa.Integer(), nullable=False),
        sa.Column('draft_revision_at_publish', sa.Integer(), nullable=False),
        sa.Column('schema_snapshot', _JSON_PAYLOAD_TYPE, nullable=False),
        sa.Column('schema_hash', sa.String(length=64), nullable=False),
        sa.Column('created_by', sa.Uuid(), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint('version_number >= 1', name='ck_gpcv_version_number_positive'),
        sa.CheckConstraint('draft_revision_at_publish >= 1', name='ck_gpcv_draft_revision_positive'),
        sa.CheckConstraint('length(trim(schema_hash)) = 64', name='ck_gpcv_schema_hash_length'),
        sa.ForeignKeyConstraint(
            ['game_platform_id'],
            ['game_platforms.id'],
            name='fk_gpcv_game_platform_id_gp',
            ondelete='RESTRICT',
        ),
        sa.ForeignKeyConstraint(
            ['created_by'],
            ['users.id'],
            name='fk_gpcv_created_by_users',
            ondelete='SET NULL',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint(
            'game_platform_id',
            'version_number',
            name='uq_gpcv_gp_id_version_number',
        ),
    )
    op.create_index(
        'idx_gpcv_gp_id_version_desc',
        'game_platform_config_versions',
        ['game_platform_id', sa.literal_column('version_number DESC')],
        unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(_CONFIG_VERSION_IMMUTABILITY_FUNCTION_SQL)
        op.execute(_CONFIG_VERSION_IMMUTABILITY_TRIGGER_SQL)


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(
            'DROP TRIGGER IF EXISTS trg_game_platform_config_versions_prevent_mutation '
            'ON game_platform_config_versions;'
        )
        op.execute('DROP FUNCTION IF EXISTS prevent_config_version_mutation();')

    op.drop_index('idx_gpcv_gp_id_version_desc', table_name='game_platform_config_versions')
    op.drop_table('game_platform_config_versions')

    op.drop_index('idx_gpfoo_gp_field', table_name='game_platform_field_option_overrides')
    op.drop_index(
        'uq_gpfoo_gp_field_added_value_lower',
        table_name='game_platform_field_option_overrides',
    )
    op.drop_index('uq_gpfoo_gp_option_id', table_name='game_platform_field_option_overrides')
    op.drop_table('game_platform_field_option_overrides')

    op.drop_index('idx_gpfo_field_id', table_name='game_platform_field_overrides')
    op.drop_table('game_platform_field_overrides')

    op.drop_index('idx_glfo_field_active_order', table_name='game_listing_field_options')
    op.drop_index('uq_glfo_field_id_value_lower', table_name='game_listing_field_options')
    op.drop_table('game_listing_field_options')

    op.drop_index('idx_glf_gp_order', table_name='game_listing_fields')
    op.drop_index('idx_glf_game_scope_order', table_name='game_listing_fields')
    op.drop_index('uq_glf_gp_field_key_lower', table_name='game_listing_fields')
    op.drop_index('uq_glf_game_field_key_lower', table_name='game_listing_fields')
    op.drop_table('game_listing_fields')

    op.drop_index('idx_game_platforms_game_active_order', table_name='game_platforms')
    op.drop_index('idx_game_platforms_platform_id', table_name='game_platforms')
    op.drop_table('game_platforms')

    op.drop_index('idx_platforms_active_order', table_name='platforms')
    op.drop_index('uq_platforms_slug_lower', table_name='platforms')
    op.drop_index('uq_platforms_name_lower', table_name='platforms')
    op.drop_table('platforms')

    op.drop_index('idx_games_active_order', table_name='games')
    op.drop_index('uq_games_slug_lower', table_name='games')
    op.drop_index('uq_games_name_lower', table_name='games')
    op.drop_table('games')
