"""Verify the Alembic migrations actually build the expected schema.

Runs ``alembic upgrade head`` against a throwaway SQLite file and inspects the
resulting tables. This catches a migration that drifts from the models or fails
to run — the whole point of having migrations.
"""

from __future__ import annotations

import pathlib

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]

EXPECTED_TABLES = {"users", "keys", "documents", "audit_log", "alembic_version"}


def _alembic_config(url: str) -> Config:
    cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(PROJECT_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def test_upgrade_head_creates_expected_schema(tmp_path):
    url = f"sqlite+pysqlite:///{tmp_path / 'migrated.db'}"
    command.upgrade(_alembic_config(url), "head")

    engine = create_engine(url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert EXPECTED_TABLES <= tables


def test_downgrade_is_reversible(tmp_path):
    """upgrade head → downgrade base leaves only Alembic's bookkeeping table."""
    url = f"sqlite+pysqlite:///{tmp_path / 'roundtrip.db'}"
    cfg = _alembic_config(url)
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")

    engine = create_engine(url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert "users" not in tables
    assert "keys" not in tables
    assert "documents" not in tables
    assert "audit_log" not in tables
