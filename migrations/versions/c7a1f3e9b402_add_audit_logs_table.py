"""add audit_logs table

Revision ID: c7a1f3e9b402
Revises: b19e437d37ac
Create Date: 2026-12-07 16:50:00.000000

"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


# revision identifiers, used by Alembic.
revision = 'c7a1f3e9b402'
down_revision = 'b19e437d37ac'
branch_labels = None
depends_on = None


_JSON_PAYLOAD_TYPE = sa.JSON().with_variant(
    postgresql.JSONB(astext_type=sa.Text()),
    'postgresql',
)

_IMMUTABILITY_FUNCTION_SQL = """
CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'audit_logs is append-only; DELETE operations are prohibited.';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Allow PostgreSQL ON DELETE SET NULL when the referenced user row has been deleted,
        -- provided no other audit columns are modified.
        IF OLD.actor_user_id IS NOT NULL
           AND NEW.actor_user_id IS NULL
           AND NEW.id = OLD.id
           AND NEW.action = OLD.action
           AND NEW.resource_type IS NOT DISTINCT FROM OLD.resource_type
           AND NEW.resource_id IS NOT DISTINCT FROM OLD.resource_id
           AND NEW.description IS NOT DISTINCT FROM OLD.description
           AND NEW.old_values IS NOT DISTINCT FROM OLD.old_values
           AND NEW.new_values IS NOT DISTINCT FROM OLD.new_values
           AND NEW.metadata IS NOT DISTINCT FROM OLD.metadata
           AND NEW.ip_address IS NOT DISTINCT FROM OLD.ip_address
           AND NEW.user_agent IS NOT DISTINCT FROM OLD.user_agent
           AND NEW.request_id IS NOT DISTINCT FROM OLD.request_id
           AND NEW.created_at = OLD.created_at
           AND NOT EXISTS (
               SELECT 1 FROM users WHERE id = OLD.actor_user_id
           ) THEN
            RETURN NEW;
        END IF;

        RAISE EXCEPTION 'audit_logs is append-only; UPDATE operations are prohibited.';
    END IF;

    RETURN NULL;
END;
$$;
"""

_IMMUTABILITY_TRIGGER_SQL = """
CREATE TRIGGER trg_audit_logs_prevent_mutation
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION prevent_audit_logs_mutation();
"""


def upgrade():
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.Uuid(), nullable=False),
        sa.Column('actor_user_id', sa.Uuid(), nullable=True),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('resource_type', sa.String(length=64), nullable=True),
        sa.Column('resource_id', sa.String(length=64), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('old_values', _JSON_PAYLOAD_TYPE, nullable=True),
        sa.Column('new_values', _JSON_PAYLOAD_TYPE, nullable=True),
        sa.Column('metadata', _JSON_PAYLOAD_TYPE, nullable=True),
        sa.Column('ip_address', sa.String(length=45), nullable=True),
        sa.Column('user_agent', sa.String(length=512), nullable=True),
        sa.Column('request_id', sa.String(length=64), nullable=True),
        sa.Column(
            'created_at',
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            'length(trim(action)) > 0',
            name='ck_audit_logs_action_not_empty',
        ),
        sa.ForeignKeyConstraint(
            ['actor_user_id'],
            ['users.id'],
            name='fk_audit_logs_actor_user_id_users',
            ondelete='SET NULL',
        ),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'idx_audit_logs_created_at_id',
        'audit_logs',
        [sa.literal_column('created_at DESC'), sa.literal_column('id DESC')],
        unique=False,
    )
    op.create_index(
        'idx_audit_logs_actor_created_at',
        'audit_logs',
        ['actor_user_id', 'created_at'],
        unique=False,
    )
    op.create_index(
        'idx_audit_logs_action_created_at',
        'audit_logs',
        ['action', 'created_at'],
        unique=False,
    )
    op.create_index(
        'idx_audit_logs_resource_history',
        'audit_logs',
        ['resource_type', 'resource_id', 'created_at'],
        unique=False,
    )

    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(_IMMUTABILITY_FUNCTION_SQL)
        op.execute(_IMMUTABILITY_TRIGGER_SQL)


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(
            'DROP TRIGGER IF EXISTS trg_audit_logs_prevent_mutation ON audit_logs;'
        )
        op.execute('DROP FUNCTION IF EXISTS prevent_audit_logs_mutation();')

    op.drop_index('idx_audit_logs_resource_history', table_name='audit_logs')
    op.drop_index('idx_audit_logs_action_created_at', table_name='audit_logs')
    op.drop_index('idx_audit_logs_actor_created_at', table_name='audit_logs')
    op.drop_index('idx_audit_logs_created_at_id', table_name='audit_logs')
    op.drop_table('audit_logs')
