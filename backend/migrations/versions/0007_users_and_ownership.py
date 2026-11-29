"""users, sessions, and resource ownership

Revision ID: 0007
Revises: 0006
"""
from alembic import context, op
import sqlalchemy as sa


revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def _unique_name(table: str, column: str, fallback: str) -> str:
    if context.is_offline_mode():
        return f"{table}_{column}_key"
    inspector = sa.inspect(op.get_bind())
    for constraint in inspector.get_unique_constraints(table):
        if constraint["column_names"] == [column]:
            return constraint["name"] or fallback
    raise RuntimeError(f"Expected unique constraint on {table}.{column} was not found.")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_table(
        "auth_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_auth_sessions_token_hash"),
    )
    op.create_index("ix_auth_sessions_user_id", "auth_sessions", ["user_id"], unique=False)
    op.create_index("ix_auth_sessions_expires_at", "auth_sessions", ["expires_at"], unique=False)

    project_unique = _unique_name("projects", "repository_url", "uq_projects_repository_url")
    with op.batch_alter_table(
        "projects", naming_convention={"uq": "uq_%(table_name)s_%(column_0_name)s"}
    ) as batch:
        batch.drop_constraint(project_unique, type_="unique")
        batch.add_column(sa.Column("user_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key("fk_projects_user_id_users", "users", ["user_id"], ["id"], ondelete="CASCADE")
        batch.create_index("ix_projects_user_id", ["user_id"], unique=False)
        batch.create_unique_constraint("uq_projects_user_repository", ["user_id", "repository_url"])

    policy_unique = _unique_name("policies", "name", "uq_policies_name")
    with op.batch_alter_table(
        "policies", naming_convention={"uq": "uq_%(table_name)s_%(column_0_name)s"}
    ) as batch:
        batch.drop_constraint(policy_unique, type_="unique")
        batch.add_column(sa.Column("user_id", sa.Uuid(), nullable=True))
        batch.create_foreign_key("fk_policies_user_id_users", "users", ["user_id"], ["id"], ondelete="CASCADE")
        batch.create_index("ix_policies_user_id", ["user_id"], unique=False)
        batch.create_unique_constraint("uq_policies_user_name", ["user_id", "name"])

    op.create_index(
        "ix_policies_user_default", "policies", ["user_id"], unique=True,
        postgresql_where=sa.text("is_default = true"),
        sqlite_where=sa.text("is_default = 1"),
    )


def downgrade() -> None:
    op.drop_index("ix_policies_user_default", table_name="policies")
    with op.batch_alter_table("policies") as batch:
        batch.drop_constraint("uq_policies_user_name", type_="unique")
        batch.drop_index("ix_policies_user_id")
        batch.drop_constraint("fk_policies_user_id_users", type_="foreignkey")
        batch.drop_column("user_id")
        batch.create_unique_constraint("uq_policies_name", ["name"])
    with op.batch_alter_table("projects") as batch:
        batch.drop_constraint("uq_projects_user_repository", type_="unique")
        batch.drop_index("ix_projects_user_id")
        batch.drop_constraint("fk_projects_user_id_users", type_="foreignkey")
        batch.drop_column("user_id")
        batch.create_unique_constraint("uq_projects_repository_url", ["repository_url"])
    op.drop_index("ix_auth_sessions_expires_at", table_name="auth_sessions")
    op.drop_index("ix_auth_sessions_user_id", table_name="auth_sessions")
    op.drop_table("auth_sessions")
    op.drop_table("users")
