"""Alembic migration environment.

The target schema is :data:`app.database.Base.metadata` (importing ``app.models``
registers every table on it). The database URL is resolved from the Alembic
config override if present, otherwise from the application's ``DATABASE_URL``
setting — so ``alembic upgrade head`` in production picks up the same URL the app
uses, normalised to the psycopg driver.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from app import models  # noqa: F401  (import registers tables on Base.metadata)
from app.config import get_settings
from app.database import Base, normalize_database_url

config = context.config
if config.config_file_name is not None:
    # disable_existing_loggers=False so we don't silence the app's own loggers
    # when migrations run in-process (e.g. from the test suite).
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _database_url() -> str:
    override = config.get_main_option("sqlalchemy.url")
    if override:
        return normalize_database_url(override)
    return normalize_database_url(get_settings().database_url)


def run_migrations_offline() -> None:
    """Emit SQL to stdout without a live DB connection (``alembic upgrade --sql``)."""
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database connection."""
    connectable = create_engine(_database_url(), poolclass=pool.NullPool, future=True)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            # SQLite can't ALTER in place; batch mode rebuilds tables instead.
            render_as_batch=connection.dialect.name == "sqlite",
        )
        with context.begin_transaction():
            context.run_migrations()
    connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
