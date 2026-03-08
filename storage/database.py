"""
SafeChat — Storage Layer
SQLite database for encrypted messages, users, and sessions.
JSON export for audit logs.
All sensitive fields encrypted at rest using Fernet (AES-128-CBC).
"""
import sqlite3
import json
import os
import datetime
from core.security import encrypt_database_field, decrypt_database_field


class Database:
    """
    SQLite database for SafeChat.
    Sensitive fields (message content, display names) are Fernet-encrypted at rest.
    Uses connection-per-call for file databases, shared conn for :memory: testing.
    """

    def __init__(self, db_path: str = None, enc_key: bytes = None):
        if db_path is None:
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            db_path = os.path.join(base, "data", "safechat.db")
            os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._path = db_path
        self._enc_key = enc_key          # Fernet key for field-level encryption
        self._mem_conn = None
        if db_path == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._mem_conn.row_factory = sqlite3.Row
        self._init_tables()

    def _get_conn(self):
        if self._mem_conn:
            return self._mem_conn
        conn = sqlite3.connect(self._path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _close(self, conn):
        if not self._mem_conn:
            conn.close()

    def _enc(self, value: str) -> str:
        """Encrypt field if key available."""
        if self._enc_key and value:
            return encrypt_database_field(value, self._enc_key)
        return value

    def _dec(self, value: str) -> str:
        """Decrypt field if key available."""
        if self._enc_key and value:
            try:
                return decrypt_database_field(value, self._enc_key)
            except Exception:
                return value
        return value

    def _init_tables(self):
        conn = self._get_conn()
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT,
                password_hash TEXT NOT NULL,
                session_token TEXT,
                created_at TEXT,
                last_login TEXT,
                is_active INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                content_encrypted TEXT NOT NULL,
                nonce TEXT NOT NULL,
                hmac_signature TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                is_read INTEGER DEFAULT 0,
                is_deleted INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                token TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_valid INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                action TEXT NOT NULL,
                detail TEXT,
                ip_address TEXT DEFAULT 'localhost',
                recorded_at TEXT NOT NULL
            );
        """)
        conn.commit()
        self._close(conn)

    # ── Users ─────────────────────────────────────────────────────────────────

    def create_user(self, username: str, display_name: str,
                    password_hash: str) -> bool:
        """Create a new user. Returns False if username taken."""
        conn = self._get_conn()
        try:
            now = datetime.datetime.now().isoformat()
            conn.execute(
                """INSERT INTO users
                   (username, display_name, password_hash, created_at)
                   VALUES (?, ?, ?, ?)""",
                (username, self._enc(display_name), password_hash, now)
            )
            conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        finally:
            self._close(conn)

    def get_user(self, username: str) -> dict:
        """Fetch user record by username."""
        conn = self._get_conn()
        row = conn.execute(
            "SELECT * FROM users WHERE username=?", (username,)
        ).fetchone()
        self._close(conn)
        if not row:
            return None
        d = dict(row)
        d["display_name"] = self._dec(d.get("display_name", "") or "")
        return d

    def update_last_login(self, username: str, token: str) -> None:
        conn = self._get_conn()
        now = datetime.datetime.now().isoformat()
        conn.execute(
            "UPDATE users SET last_login=?, session_token=? WHERE username=?",
            (now, token, username)
        )
        conn.commit()
        self._close(conn)

    def get_all_users(self) -> list:
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT id, username, display_name, created_at, last_login, is_active FROM users"
        ).fetchall()
        self._close(conn)
        result = []
        for r in rows:
            d = dict(r)
            d["display_name"] = self._dec(d.get("display_name", "") or "")
            result.append(d)
        return result

    def invalidate_session(self, username: str) -> None:
        conn = self._get_conn()
        conn.execute(
            "UPDATE users SET session_token=NULL WHERE username=?", (username,)
        )
        conn.commit()
        self._close(conn)

    # ── Messages ──────────────────────────────────────────────────────────────

    def save_message(self, sender: str, recipient: str,
                     content_encrypted: str, nonce: str,
                     hmac_sig: str, timestamp: str) -> int:
        """Save encrypted message to database. Returns new message id."""
        conn = self._get_conn()
        cur = conn.execute(
            """INSERT INTO messages
               (sender, recipient, content_encrypted, nonce, hmac_signature, timestamp)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (sender, recipient, content_encrypted, nonce, hmac_sig, timestamp)
        )
        conn.commit()
        msg_id = cur.lastrowid
        self._close(conn)
        return msg_id

    def get_conversation(self, user_a: str, user_b: str) -> list:
        """Fetch all messages between two users, oldest first."""
        conn = self._get_conn()
        rows = conn.execute(
            """SELECT * FROM messages
               WHERE ((sender=? AND recipient=?) OR (sender=? AND recipient=?))
               AND is_deleted=0
               ORDER BY id ASC""",
            (user_a, user_b, user_b, user_a)
        ).fetchall()
        self._close(conn)
        return [dict(r) for r in rows]

    def get_inbox(self, username: str) -> list:
        """Get all messages where user is recipient."""
        conn = self._get_conn()
        rows = conn.execute(
            """SELECT * FROM messages WHERE recipient=? AND is_deleted=0
               ORDER BY id DESC LIMIT 100""",
            (username,)
        ).fetchall()
        self._close(conn)
        return [dict(r) for r in rows]

    def mark_read(self, msg_id: int) -> None:
        conn = self._get_conn()
        conn.execute("UPDATE messages SET is_read=1 WHERE id=?", (msg_id,))
        conn.commit()
        self._close(conn)

    def delete_message(self, msg_id: int, username: str) -> bool:
        """Soft-delete a message (only sender can delete)."""
        conn = self._get_conn()
        cur = conn.execute(
            "UPDATE messages SET is_deleted=1 WHERE id=? AND sender=?",
            (msg_id, username)
        )
        conn.commit()
        affected = cur.rowcount
        self._close(conn)
        return affected > 0

    def get_unread_count(self, username: str) -> int:
        conn = self._get_conn()
        count = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE recipient=? AND is_read=0 AND is_deleted=0",
            (username,)
        ).fetchone()[0]
        self._close(conn)
        return count

    # ── Sessions ──────────────────────────────────────────────────────────────

    def create_session(self, username: str, token: str) -> None:
        conn = self._get_conn()
        now = datetime.datetime.now()
        expires = (now + datetime.timedelta(hours=8)).isoformat()
        conn.execute(
            "INSERT INTO sessions (username, token, created_at, expires_at) VALUES (?,?,?,?)",
            (username, token, now.isoformat(), expires)
        )
        conn.commit()
        self._close(conn)

    def validate_session(self, username: str, token: str) -> bool:
        conn = self._get_conn()
        row = conn.execute(
            """SELECT * FROM sessions WHERE username=? AND token=?
               AND is_valid=1""",
            (username, token)
        ).fetchone()
        self._close(conn)
        if not row:
            return False
        expires = datetime.datetime.fromisoformat(row["expires_at"])
        return datetime.datetime.now() < expires

    # ── Audit Log ─────────────────────────────────────────────────────────────

    def log_action(self, username: str, action: str, detail: str = "") -> None:
        conn = self._get_conn()
        now = datetime.datetime.now().isoformat()
        conn.execute(
            "INSERT INTO audit_log (username, action, detail, recorded_at) VALUES (?,?,?,?)",
            (username, action, detail, now)
        )
        conn.commit()
        self._close(conn)

    def get_audit_log(self, limit: int = 100) -> list:
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        self._close(conn)
        return [dict(r) for r in rows]

    # ── Stats ─────────────────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        conn = self._get_conn()
        users   = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        msgs    = conn.execute("SELECT COUNT(*) FROM messages WHERE is_deleted=0").fetchone()[0]
        unread  = conn.execute("SELECT COUNT(*) FROM messages WHERE is_read=0 AND is_deleted=0").fetchone()[0]
        sessions = conn.execute("SELECT COUNT(*) FROM sessions WHERE is_valid=1").fetchone()[0]
        self._close(conn)
        return {"users": users, "messages": msgs,
                "unread": unread, "sessions": sessions}

    def clear_all(self):
        conn = self._get_conn()
        conn.executescript("""
            DELETE FROM messages;
            DELETE FROM sessions;
            DELETE FROM audit_log;
        """)
        conn.commit()
        self._close(conn)


# ── JSON Export ───────────────────────────────────────────────────────────────

class FileExport:
    """Exports audit logs and session summaries to JSON (no plaintext messages)."""

    def __init__(self):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self._dir = os.path.join(base, "data", "exports")
        os.makedirs(self._dir, exist_ok=True)

    def export_audit(self, audit_rows: list, stats: dict) -> str:
        """Export audit log (no message content) to JSON file."""
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(self._dir, f"safechat_audit_{ts}.json")
        payload = {
            "tool": "SafeChat",
            "version": "1.0",
            "export_timestamp": datetime.datetime.now().isoformat(),
            "note": "Message content is NOT exported — encrypted at rest only.",
            "statistics": stats,
            "audit_log": audit_rows,
        }
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)
        return path
