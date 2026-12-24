"""Remove the table behind the old in-app tamper simulation.

Revision ID: 0002
Revises: 0001
"""
import json

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A simulation left un-restored would otherwise stay in the log as real damage.
    conn = op.get_bind()
    for index, original in conn.execute(sa.text("SELECT block_index, original_json FROM audit_tamper_backups")).all():
        block = json.loads(original)
        conn.execute(sa.text("UPDATE audit_blocks SET payload_json = :p, payload_hash = :ph, block_hash = :bh "
                             "WHERE block_index = :i"),
                     {"p": json.dumps(block["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=True),
                      "ph": block["payload_hash"], "bh": block["block_hash"], "i": index})
    op.drop_table("audit_tamper_backups")


def downgrade() -> None:
    op.create_table("audit_tamper_backups",
                    sa.Column("block_index", sa.Integer(), autoincrement=False, nullable=False),
                    sa.Column("original_json", sa.Text(), nullable=False),
                    sa.Column("tampered_at", sa.DateTime(), nullable=False),
                    sa.PrimaryKeyConstraint("block_index"))
