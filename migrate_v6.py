"""Back up and migrate a v5 AuthShield SQLite database to v6."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3

from sqlalchemy.dialects.sqlite import dialect
from sqlalchemy.schema import CreateIndex, CreateTable

from app.models import Alert, AlertStatusChange, BlockPolicy, LoginEvent, TemporaryBlock


COLUMNS = {
    "ml_class": "VARCHAR(20)",
    "window_seconds": "INTEGER",
    "distinct_usernames": "INTEGER",
    "distinct_ips": "INTEGER",
    "last_event_id": "INTEGER REFERENCES login_events(id) ON DELETE SET NULL",
}
TABLES = (AlertStatusChange.__table__, BlockPolicy.__table__, TemporaryBlock.__table__)
INDEX_NAMES = {"ix_login_events_app_ip_time", "ix_login_events_app_user_time", "ix_alerts_group_time"}


def backup_database(path, uri):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = path.with_name(f"{path.name}.backup-v6-{stamp}")
    os.close(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    try:
        with closing(sqlite3.connect(uri + "?mode=ro", uri=True)) as source:
            with closing(sqlite3.connect(backup)) as target:
                source.backup(target)
                if target.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise RuntimeError("Backup integrity check failed.")
    except Exception:
        backup.unlink(missing_ok=True)
        raise
    return backup


def migrate(database_path):
    path = Path(database_path).resolve(strict=True)
    uri = path.as_uri()
    sql = dialect()
    with closing(sqlite3.connect(uri + "?mode=rw", uri=True)) as connection:
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        columns = {row[1] for row in connection.execute("PRAGMA table_info(alerts)")}
        indexes = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        if not {"organizations", "users", "applications", "login_events", "alerts", "managed_ips"} <= tables:
            raise RuntimeError("A v5 AuthShield database is required.")
        if not {"risk_score", "ml_probability"} <= columns:
            raise RuntimeError("Apply v5 before v6.")
        new_indexes = [index for table in (*TABLES, Alert.__table__, LoginEvent.__table__) for index in table.indexes
                       if (table in TABLES or index.name in INDEX_NAMES) and index.name not in indexes]
        new_tables = [table for table in TABLES if table.name not in tables]
        new_columns = COLUMNS.keys() - columns
        if not (new_columns or new_tables or new_indexes):
            return None
        backup = backup_database(path, uri)
        for table in new_tables:
            connection.execute(str(CreateTable(table).compile(dialect=sql)))
        for name in sorted(new_columns):
            connection.execute(f"ALTER TABLE alerts ADD COLUMN {name} {COLUMNS[name]}")
        for index in new_indexes:
            connection.execute(str(CreateIndex(index).compile(dialect=sql)))
        if connection.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("Database foreign key check failed.")
        if connection.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Database integrity check failed.")
        connection.commit()
        return backup


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path, help="Explicit path to a v5 database")
    backup = migrate(parser.parse_args().database)
    print(f"Migration complete. Backup: {backup}" if backup else "Schema is already current.")
