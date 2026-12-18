import os
import sqlite3
from datetime import date, datetime

# User data is stored on disk so registrations survive server restarts.
# MySQL is used when it is available; otherwise SQLite (healthcare.db).

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SQLITE_PATH = os.path.join(BASE_DIR, "healthcare.db")

MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "127.0.0.1"),
    "port": int(os.environ.get("MYSQL_PORT", "3306")),
    "user": os.environ.get("MYSQL_USER", "healthapp"),
    "password": os.environ.get("MYSQL_PASSWORD", "health123"),
    "database": os.environ.get("MYSQL_DATABASE", "healthcare_db"),
}

_backend = None  # "mysql" or "sqlite"
_mysql_pool = None


MYSQL_TABLES = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(150) NOT NULL,
        email VARCHAR(255) NOT NULL,
        mobile VARCHAR(30) NULL,
        gender VARCHAR(30) NULL,
        password VARCHAR(255) NOT NULL,
        role VARCHAR(50) NOT NULL,
        dob DATE NULL,
        health_id VARCHAR(50) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE KEY uq_users_email (email),
        UNIQUE KEY uq_users_health_id (health_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS access_requests (
        id INT AUTO_INCREMENT PRIMARY KEY,
        health_id VARCHAR(50) NOT NULL,
        patient_id INT NULL,
        doctor_name VARCHAR(150) NULL,
        purpose TEXT NULL,
        status VARCHAR(50) NOT NULL DEFAULT 'pending',
        permission VARCHAR(20) NOT NULL DEFAULT 'READ',
        access_token VARCHAR(100) NULL,
        access_token_hash VARCHAR(128) NULL,
        token_expiry DATETIME NULL,
        otp_used TINYINT(1) NOT NULL DEFAULT 0,
        otp_attempts INT NOT NULL DEFAULT 0,
        patient_approved TINYINT(1) NOT NULL DEFAULT 0,
        session_duration_minutes INT NOT NULL DEFAULT 15,
        authorized_until DATETIME NULL,
        revoked_at DATETIME NULL,
        revoked_by INT NULL,
        flow_type VARCHAR(40) NOT NULL DEFAULT 'record_access',
        requester_user_id INT NULL,
        requester_email VARCHAR(255) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS medical_records (
        id INT AUTO_INCREMENT PRIMARY KEY,
        patient_id INT NOT NULL,
        hospital_id INT NULL,
        doctor_id INT NULL,
        record_type VARCHAR(100) NOT NULL,
        file_name VARCHAR(255) NOT NULL,
        file_path VARCHAR(500) NOT NULL,
        checkup_date DATE NULL,
        disease TEXT NULL,
        treatment TEXT NULL,
        medicine TEXT NULL,
        treatment_duration TEXT NULL,
        upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id INT AUTO_INCREMENT PRIMARY KEY,
        action VARCHAR(100) NOT NULL,
        performed_by INT NULL,
        target_health_id VARCHAR(50) NULL,
        record_id INT NULL,
        details TEXT NULL,
        success TINYINT(1) NOT NULL DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS admin_alerts (
        id INT AUTO_INCREMENT PRIMARY KEY,
        alert_type VARCHAR(100) NOT NULL,
        message TEXT NOT NULL,
        health_id VARCHAR(50) NULL,
        record_id INT NULL,
        performed_by INT NULL,
        is_read TINYINT(1) NOT NULL DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """,
]

SQLITE_TABLES = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        mobile TEXT,
        gender TEXT,
        password TEXT NOT NULL,
        role TEXT NOT NULL,
        dob TEXT,
        health_id TEXT UNIQUE,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS access_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        health_id TEXT NOT NULL,
        patient_id INTEGER,
        doctor_name TEXT,
        purpose TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        permission TEXT NOT NULL DEFAULT 'READ',
        access_token TEXT,
        access_token_hash TEXT,
        token_expiry TEXT,
        otp_used INTEGER NOT NULL DEFAULT 0,
        otp_attempts INTEGER NOT NULL DEFAULT 0,
        patient_approved INTEGER NOT NULL DEFAULT 0,
        session_duration_minutes INTEGER NOT NULL DEFAULT 15,
        authorized_until TEXT,
        revoked_at TEXT,
        revoked_by INTEGER,
        flow_type TEXT NOT NULL DEFAULT 'record_access',
        requester_user_id INTEGER,
        requester_email TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS medical_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id INTEGER NOT NULL,
        hospital_id INTEGER,
        doctor_id INTEGER,
        record_type TEXT NOT NULL,
        file_name TEXT NOT NULL,
        file_path TEXT NOT NULL,
        checkup_date TEXT,
        disease TEXT,
        treatment TEXT,
        medicine TEXT,
        treatment_duration TEXT,
        upload_date TEXT DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        action TEXT NOT NULL,
        performed_by INTEGER,
        target_health_id TEXT,
        record_id INTEGER,
        details TEXT,
        success INTEGER NOT NULL DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS admin_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_type TEXT NOT NULL,
        message TEXT NOT NULL,
        health_id TEXT,
        record_id INTEGER,
        performed_by INTEGER,
        is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
    """,
]


def _adapt_sql_for_sqlite(query):
    sql = query.replace("%s", "?")
    sql = sql.replace("NOW()", "datetime('now', 'localtime')")
    return sql


def _adapt_params_for_sqlite(params):
    adapted = []
    for value in params:
        if isinstance(value, datetime):
            adapted.append(value.strftime("%Y-%m-%d %H:%M:%S"))
        elif isinstance(value, date):
            adapted.append(value.isoformat())
        else:
            adapted.append(value)
    return tuple(adapted)


class SQLiteCursor:
    """Looks like a MySQL cursor so existing app.py queries keep working."""

    def __init__(self, connection, dictionary=False):
        self._conn = connection
        self._dictionary = dictionary
        self._cursor = connection.cursor()
        self.rowcount = 0
        self.lastrowid = None

    def execute(self, query, params=None):
        sql = _adapt_sql_for_sqlite(query)
        if params is None:
            self._cursor.execute(sql)
        else:
            self._cursor.execute(sql, _adapt_params_for_sqlite(params))
        self.rowcount = self._cursor.rowcount
        self.lastrowid = self._cursor.lastrowid
        return self

    def fetchone(self):
        row = self._cursor.fetchone()
        if row is None:
            return None
        if self._dictionary:
            return dict(row)
        return tuple(row)

    def fetchall(self):
        rows = self._cursor.fetchall()
        if self._dictionary:
            return [dict(r) for r in rows]
        return [tuple(r) for r in rows]

    def close(self):
        self._cursor.close()


class SQLiteConnection:
    def __init__(self, path):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")

    def cursor(self, dictionary=False):
        return SQLiteCursor(self._conn, dictionary=dictionary)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()

    def is_connected(self):
        try:
            self._conn.execute("SELECT 1")
            return True
        except sqlite3.Error:
            return False


USER_MIGRATIONS = [
    ("mobile", "VARCHAR(30) NULL", "TEXT"),
    ("gender", "VARCHAR(30) NULL", "TEXT"),
]

ACCESS_REQUEST_MIGRATIONS = [
    ("patient_id", "INT NULL", "INTEGER"),
    ("access_token_hash", "VARCHAR(128) NULL", "TEXT"),
    ("otp_used", "TINYINT(1) NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
    ("otp_attempts", "INT NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
    ("patient_approved", "TINYINT(1) NOT NULL DEFAULT 0", "INTEGER NOT NULL DEFAULT 0"),
    ("session_duration_minutes", "INT NOT NULL DEFAULT 15", "INTEGER NOT NULL DEFAULT 15"),
    ("authorized_until", "DATETIME NULL", "TEXT"),
    ("revoked_at", "DATETIME NULL", "TEXT"),
    ("revoked_by", "INT NULL", "INTEGER"),
    ("flow_type", "VARCHAR(40) NOT NULL DEFAULT 'record_access'", "TEXT NOT NULL DEFAULT 'record_access'"),
]


def _ensure_mysql_columns(cursor, db_name):
    for table_name, specs in (("users", USER_MIGRATIONS), ("access_requests", ACCESS_REQUEST_MIGRATIONS)):
        cursor.execute(
            "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS "
            "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s",
            (db_name, table_name),
        )
        existing = {row[0] for row in cursor.fetchall()}
        for col_name, mysql_def, _ in specs:
            if col_name not in existing:
                cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {mysql_def}")


def _ensure_sqlite_columns(conn):
    for table_name, specs in (("users", USER_MIGRATIONS), ("access_requests", ACCESS_REQUEST_MIGRATIONS)):
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
        for col_name, _, sqlite_def in specs:
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {sqlite_def}")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_users_health_id ON users(health_id) WHERE health_id IS NOT NULL"
    )


def _try_mysql():
    try:
        import mysql.connector
        from mysql.connector import pooling
    except ImportError:
        return None

    try:
        conn = mysql.connector.connect(
            host=MYSQL_CONFIG["host"],
            port=MYSQL_CONFIG["port"],
            user=MYSQL_CONFIG["user"],
            password=MYSQL_CONFIG["password"],
            connect_timeout=3,
            use_pure=True,
        )
        cursor = conn.cursor()
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{MYSQL_CONFIG['database']}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        cursor.execute(f"USE `{MYSQL_CONFIG['database']}`")
        for statement in MYSQL_TABLES:
            cursor.execute(statement)
        _ensure_mysql_columns(cursor, MYSQL_CONFIG["database"])
        conn.commit()
        cursor.close()
        conn.close()

        pool = pooling.MySQLConnectionPool(
            pool_name="healthcare_pool",
            pool_size=8,
            pool_reset_session=True,
            host=MYSQL_CONFIG["host"],
            port=MYSQL_CONFIG["port"],
            user=MYSQL_CONFIG["user"],
            password=MYSQL_CONFIG["password"],
            database=MYSQL_CONFIG["database"],
            use_pure=True,
            connect_timeout=5,
        )
        return pool
    except Exception as exc:
        print(f"[database] MySQL unavailable ({exc}). Using SQLite file instead.")
        return None


def _init_sqlite():
    conn = sqlite3.connect(SQLITE_PATH)
    try:
        for statement in SQLITE_TABLES:
            conn.execute(statement)
        _ensure_sqlite_columns(conn)
        conn.commit()
    finally:
        conn.close()


PASSWORD_HASH_METHOD = "pbkdf2:sha256:60000"


def hash_password(password):
    from werkzeug.security import generate_password_hash
    return generate_password_hash(password, method=PASSWORD_HASH_METHOD)


def init_db():
    """Create tables and pick a backend. Called once when the server starts."""
    global _backend, _mysql_pool

    use_mysql = os.environ.get("USE_MYSQL", "").strip() in {"1", "true", "True"}
    prefer_sqlite = (
        os.environ.get("USE_SQLITE", "").strip() in {"1", "true", "True"}
        or os.path.exists(SQLITE_PATH)
        or not use_mysql
    )

    if prefer_sqlite and not use_mysql:
        _init_sqlite()
        _backend = "sqlite"
        print(f"[database] Saving user data in SQLite: {SQLITE_PATH}")
        return

    pool = _try_mysql()
    if pool is not None:
        _mysql_pool = pool
        _backend = "mysql"
        print("[database] Saving user data in MySQL database healthcare_db")
        return

    _init_sqlite()
    _backend = "sqlite"
    print(f"[database] Saving user data in SQLite: {SQLITE_PATH}")


DEMO_USERS = []
DEMO_PASSWORD = ""


def seed_demo_users():
    """Demo accounts are disabled; all users must register with a real email."""
    return


def get_db_connection():
    """Return a live connection. User rows are committed by the caller."""
    if _backend is None:
        init_db()

    if _backend == "mysql":
        return _mysql_pool.get_connection()

    return SQLiteConnection(SQLITE_PATH)


def get_storage_info():
    if _backend == "mysql":
        return "MySQL", MYSQL_CONFIG["database"]
    return "SQLite", SQLITE_PATH
