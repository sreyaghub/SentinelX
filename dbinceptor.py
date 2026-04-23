"""
db_interceptor.py — Database Query Interceptor
================================================
Wraps sqlite3 / SQLAlchemy connections to automatically log and
scan every query for injection patterns before execution.

Usage (sqlite3):
    from db_interceptor import SafeConnection
    conn = SafeConnection("myapp.db", source="webapp")
    conn.execute("SELECT * FROM users WHERE id=?", (1,))   # logged + scanned

Usage (as context manager):
    with SafeConnection("myapp.db") as conn:
        conn.execute("SELECT 1")
"""

import sqlite3
import re
import logging
from datetime import datetime
from monitor import check_sql_injection, DB_PATH   # reuse monitor's detection

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [DB_INTERCEPTOR] %(levelname)s — %(message)s",
)
logger = logging.getLogger("db_interceptor")


class InterceptedCursor:
    """Wraps sqlite3.Cursor to intercept all execute calls."""

    def __init__(self, real_cursor, source="unknown"):
        self._cursor = real_cursor
        self.source = source

    def execute(self, sql, params=()):
        flagged = check_sql_injection(sql, source=self.source)
        if flagged:
            logger.warning("BLOCKED query from %s: %s", self.source, sql[:120])
            raise PermissionError(
                f"Query blocked — SQL injection pattern detected.\n"
                f"Query: {sql[:120]}"
            )
        logger.info("Query from %s: %s", self.source, sql[:100])
        return self._cursor.execute(sql, params)

    def executemany(self, sql, seq):
        flagged = check_sql_injection(sql, source=self.source)
        if flagged:
            raise PermissionError("Query blocked — SQL injection detected.")
        return self._cursor.executemany(sql, seq)

    def fetchone(self):   return self._cursor.fetchone()
    def fetchall(self):   return self._cursor.fetchall()
    def fetchmany(self,n): return self._cursor.fetchmany(n)

    @property
    def lastrowid(self):  return self._cursor.lastrowid
    @property
    def rowcount(self):   return self._cursor.rowcount
    @property
    def description(self): return self._cursor.description


class SafeConnection:
    """
    Drop-in replacement for sqlite3.connect() that intercepts and logs
    every query, blocking detected SQL injection attempts.
    """

    def __init__(self, db_path, source="app"):
        self._conn = sqlite3.connect(db_path)
        self._conn.row_factory = sqlite3.Row
        self.source = source
        logger.info("SafeConnection opened → %s (source: %s)", db_path, source)

    def cursor(self):
        return InterceptedCursor(self._conn.cursor(), self.source)

    def execute(self, sql, params=()):
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def commit(self):   self._conn.commit()
    def rollback(self): self._conn.rollback()
    def close(self):    self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self._conn.commit()
        else:
            self._conn.rollback()
        self._conn.close()
        return False


# ─── Quick demo ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=== DB Interceptor Demo ===\n")

    with SafeConnection(":memory:", source="demo") as conn:
        conn.execute("CREATE TABLE users (id INTEGER, name TEXT, pwd TEXT)")
        conn.execute("INSERT INTO users VALUES (?,?,?)", (1,"alice","hash1"))
        conn.execute("INSERT INTO users VALUES (?,?,?)", (2,"bob","hash2"))
        conn.commit()

        print("[+] Legitimate query:")
        cur = conn.execute("SELECT name FROM users WHERE id=?", (1,))
        print("   Result:", dict(cur.fetchone()))

        print("\n[!] Injection attempt:")
        try:
            conn.execute("SELECT * FROM users WHERE name='' OR '1'='1'")
        except PermissionError as e:
            print("   BLOCKED:", e)

        print("\n[!] DROP TABLE attempt:")
        try:
            conn.execute("DROP TABLE users; --")
        except PermissionError as e:
            print("   BLOCKED:", e)

    print("\nAll queries logged to:", DB_PATH)