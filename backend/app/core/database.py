from collections.abc import Generator

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Base declarative class for all SQLAlchemy ORM models."""


def _configure_sqlite_engine(db_url: str) -> Engine:
    connect_args = {"check_same_thread": False} if db_url.startswith("sqlite") else {}
    engine = create_engine(db_url, connect_args=connect_args, future=True)

    if db_url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            # Enforce relational integrity and WAL concurrency on SQLite
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


_SAFE_SQLITE_MIGRATIONS: list[tuple[str, str, str]] = [
    ("alerts", "metadata_json", "JSON"),
    ("alerts", "ground_truth", "VARCHAR(32)"),
    ("executions", "triggered_by_id", "VARCHAR(36)"),
    ("executions", "duration_ms", "FLOAT"),
    ("executions", "is_benchmark_run", "BOOLEAN NOT NULL DEFAULT 0"),
    ("approval_requests", "step_id", "VARCHAR(36)"),
    ("approval_requests", "target", "VARCHAR(255)"),
    ("approval_requests", "action_parameters", "JSON"),
    ("containment_actions", "rollback_state", "JSON"),
]


def ensure_schema_upgraded(target_engine: Engine) -> None:
    """
    Create missing tables and safely add new Part 2 columns to existing SQLite tables
    without dropping or corrupting existing Part 1 records.
    """
    Base.metadata.create_all(bind=target_engine)
    if not str(target_engine.url).startswith("sqlite"):
        return

    with target_engine.begin() as conn:
        existing_cols_cache: dict[str, set[str]] = {}
        for table_name, col_name, col_ddl in _SAFE_SQLITE_MIGRATIONS:
            if table_name not in existing_cols_cache:
                rows = conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
                existing_cols_cache[table_name] = {row[1] for row in rows}
            if col_name not in existing_cols_cache[table_name]:
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
                existing_cols_cache[table_name].add(col_name)


settings = get_settings()
engine = _configure_sqlite_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request and ensure cleanup."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
