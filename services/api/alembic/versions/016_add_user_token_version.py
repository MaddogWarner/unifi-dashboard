"""Add token_version column to user table for server-side JWT revocation.

Revision ID: 016_add_user_token_version
Revises: 015_widen_cve_affected_cpe
Create Date: 2027-01-02
"""

from alembic import op

revision = "016_add_user_token_version"
down_revision = "015_widen_cve_affected_cpe"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        'ALTER TABLE "user" ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0'
    )


def downgrade() -> None:
    op.execute('ALTER TABLE "user" DROP COLUMN IF EXISTS token_version')
