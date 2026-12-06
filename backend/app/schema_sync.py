"""
create_all() (called on every startup) creates tables that don't exist yet,
but it never alters a table that already exists - so when a model gains a
new column (as happened between the first release of this project and the
auth-types/test-suites/RBAC update), an existing Postgres volume is left
with the *old* table shape. Any ORM query that touches the new column then
fails with "column ... does not exist", which surfaces to the user as a
plain 500 Internal Server Error with no obvious cause.

This is a stand-in for a real migration tool (Alembic) - see ROADMAP.md.
It only ever ADDS columns; it never drops or alters existing ones, so it
is safe to run on every startup. For anything beyond additive column
changes (renames, type changes, new NOT NULL columns without a default),
a real migration is still required.
"""
import logging
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger("apisec_dast.schema_sync")


def sync_missing_columns(engine: Engine, base) -> None:
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    with engine.begin() as conn:
        for table_name, table in base.metadata.tables.items():
            if table_name not in existing_tables:
                continue  # create_all() already handles brand-new tables

            existing_columns = {c["name"] for c in inspector.get_columns(table_name)}
            for column in table.columns:
                if column.name in existing_columns:
                    continue
                try:
                    col_type = column.type.compile(dialect=engine.dialect)
                    nullable = "" if column.nullable else " NOT NULL"
                    # Prefer server_default so existing rows get a real value.
                    # Fall back to a safe empty/null default so ALTER never fails.
                    default_clause = ""
                    if column.server_default is not None:
                        sd = column.server_default.arg if hasattr(column.server_default, "arg") else str(column.server_default)
                        default_clause = f" DEFAULT '{sd}'"
                    elif not column.nullable:
                        default_clause = " DEFAULT ''" if "CHAR" in col_type.upper() or "TEXT" in col_type.upper() else " DEFAULT 0"
                    stmt = text(
                        f'ALTER TABLE "{table_name}" ADD COLUMN "{column.name}" {col_type}{default_clause}{nullable}'
                    )
                    conn.execute(stmt)
                    logger.info(f"schema_sync: added missing column {table_name}.{column.name} (default={default_clause.strip() or 'NULL'})")
                except Exception as e:
                    logger.warning(f"schema_sync: could not add {table_name}.{column.name}: {e}")
