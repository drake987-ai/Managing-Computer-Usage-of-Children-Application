"""child_view_link: one-time link from the tray to the child-view page (D-009)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-25 10:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

import app.db.base

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "child_view_link",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("child_id", sa.Integer(), nullable=False),
        sa.Column("expires_at", app.db.base.UTCDateTime(), nullable=False),
        sa.Column("used_at", app.db.base.UTCDateTime(), nullable=True),
        sa.Column("created_at", app.db.base.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["child_id"],
            ["child.id"],
            name=op.f("fk_child_view_link_child_id_child"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["device.id"],
            name=op.f("fk_child_view_link_device_id_device"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("token_hash", name=op.f("pk_child_view_link")),
    )
    with op.batch_alter_table("child_view_link", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_child_view_link_device_id"), ["device_id"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("child_view_link", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_child_view_link_device_id"))
    op.drop_table("child_view_link")
