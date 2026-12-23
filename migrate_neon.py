"""Idempotent SQLite-to-Neon migration. Never prints connection strings or row data."""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from trustlens_core import DB_PATH, database_url, db

TABLES = {
    'users': ('id', 'email', 'password_hash', 'language', 'created_at', 'name'),
    'scans': ('id', 'created_at', 'category', 'score', 'risk', 'findings', 'owner',
              'details', 'summary', 'ai_explanation'),
}


def migrate(source_path=DB_PATH):
    source_path = Path(source_path)
    if not source_path.is_file():
        raise RuntimeError('SQLite source database is missing')
    if not database_url():
        raise RuntimeError('DATABASE_URL is required for migration')

    backup_dir = Path(__file__).parent / 'data' / 'backups'
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup_path = backup_dir / ('trustlens-before-neon-' +
                                datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '.db')
    source = sqlite3.connect(f'file:{source_path.resolve().as_posix()}?mode=ro', uri=True)
    source.row_factory = sqlite3.Row
    try:
        with sqlite3.connect(backup_path) as backup:
            source.backup(backup)
            if backup.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise RuntimeError('SQLite backup integrity check failed')
        print('SQLite backup verified:', backup_path.as_posix())
        rows = {}
        for table, columns in TABLES.items():
            available = {row[1] for row in source.execute(f'PRAGMA table_info({table})')}
            if not set(columns) <= available:
                raise RuntimeError(f'SQLite {table} schema is incomplete')
            rows[table] = [dict(row) for row in source.execute(
                f'SELECT {", ".join(columns)} FROM {table} ORDER BY id')]
    finally:
        source.close()

    target = db()
    try:
        for table, columns in TABLES.items():
            fields = ', '.join(columns)
            placeholders = ', '.join('?' for _ in columns)
            for row in rows[table]:
                values = tuple(row[column] for column in columns)
                target.execute(f'INSERT INTO {table} ({fields}) VALUES ({placeholders}) ON CONFLICT (id) DO NOTHING', values)
                stored = target.execute(f'SELECT {fields} FROM {table} WHERE id=?', (row['id'],)).fetchone()
                if stored is None or any(stored[column] != row[column] for column in columns):
                    raise RuntimeError(f'Neon {table} record conflicts with SQLite id {row["id"]}')
            target_count = target.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
            if target_count < len(rows[table]):
                raise RuntimeError(f'Neon {table} row count is below the SQLite count')
            print(f'{table}: {len(rows[table])} SQLite rows verified; {target_count} Neon rows total')
            target.execute(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), GREATEST(COALESCE((SELECT MAX(id) FROM {table}), 0), 1), (SELECT COUNT(*) > 0 FROM {table}))")
        target.commit()
    except Exception:
        target.rollback()
        raise
    finally:
        target.close()


if __name__ == '__main__':
    try:
        migrate()
    except Exception as error:
        print('Migration stopped:', type(error).__name__)
        raise SystemExit(1)
