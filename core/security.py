"""
SafeChat — Security Engine
Implements:
  - AES-128 encryption via Fernet (data at rest + in transit)
  - PBKDF2-HMAC-SHA256 password hashing (salted, 260,000 iterations)
  - HMAC-SHA256 message authentication (MITM prevention)
  - Nonce/timestamp replay attack prevention
  - Token bucket DoS rate limiting per user
  - Secure session token generation
"""

import os
import time
import hmac
import hashlib
import base64
import secrets
import struct
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


# ── Constants ──────────────────────────────────────────────────────────────────
PBKDF2_ITERATIONS   = 260_000
SALT_BYTES          = 32
NONCE_EXPIRY_SEC    = 300        # replay window: 5 minutes
MAX_MSG_PER_MIN     = 30        # DoS: max messages per user per minute
SESSION_TOKEN_BYTES = 32


# ── Password Hashing ──────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """
    Hash password with PBKDF2-HMAC-SHA256.
    Returns 'salt_hex:hash_hex' string for storage.
    Time complexity: O(1) — fixed iteration count.
    """
    salt = os.urandom(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS
    )
    return base64.b64encode(salt).decode() + ":" + base64.b64encode(dk).decode()


def verify_password(password: str, stored_hash: str) -> bool:
    """
    Verify password against stored hash using constant-time comparison.
    Constant-time prevents timing attacks.
    """
    try:
        salt_b64, hash_b64 = stored_hash.split(":")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        computed = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS
        )
        return hmac.compare_digest(computed, expected)
    except Exception:
        return False


# ── Fernet Encryption (AES-128-CBC + HMAC-SHA256) ─────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 32-byte Fernet key from password using PBKDF2.
    Time complexity: O(1) — fixed iteration count.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def generate_master_key() -> bytes:
    """Generate a random Fernet key for message encryption."""
    return Fernet.generate_key()


def encrypt_message(plaintext: str, key: bytes) -> str:
    """
    Encrypt plaintext with Fernet (AES-128-CBC + HMAC-SHA256).
    Returns base64-encoded ciphertext string.
    Provides both confidentiality and integrity (prevents MITM tampering).
    """
    f = Fernet(key)
    token = f.encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_message(ciphertext: str, key: bytes) -> str:
    """
    Decrypt Fernet ciphertext. Raises ValueError on tampered/invalid data.
    HMAC verification inside Fernet prevents MITM modification.
    """
    try:
        f = Fernet(key)
        plain = f.decrypt(ciphertext.encode("utf-8"))
        return plain.decode("utf-8")
    except InvalidToken:
        raise ValueError("Decryption failed: message may have been tampered with (MITM detected)")


def encrypt_database_field(value: str, key: bytes) -> str:
    """Encrypt a single database field (data at rest)."""
    return encrypt_message(value, key)


def decrypt_database_field(value: str, key: bytes) -> str:
    """Decrypt a single database field."""
    return decrypt_message(value, key)


# ── HMAC Message Authentication (MITM Prevention) ────────────────────────────

def sign_message(payload: str, secret: bytes) -> str:
    """
    Generate HMAC-SHA256 signature for a message payload.
    Prevents MITM modification: any change to payload invalidates signature.
    """
    sig = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256)
    return sig.hexdigest()


def verify_signature(payload: str, signature: str, secret: bytes) -> bool:
    """
    Verify HMAC-SHA256 signature using constant-time comparison.
    Returns False if payload was tampered (MITM detected).
    """
    expected = sign_message(payload, secret)
    return hmac.compare_digest(expected, signature)


# ── Replay Attack Prevention ──────────────────────────────────────────────────

class ReplayProtector:
    """
    Prevents replay attacks using nonce + timestamp validation.
    Each message carries a unique nonce; replayed messages are rejected.
    Nonces expire after NONCE_EXPIRY_SEC seconds.
    """

    def __init__(self):
        self._seen_nonces: dict = {}   # nonce → timestamp

    def generate_nonce(self) -> str:
        """Generate a cryptographically random 16-byte nonce."""
        return secrets.token_hex(16)

    def validate_and_consume(self, nonce: str, timestamp: float) -> bool:
        """
        Validate nonce + timestamp.
        Returns False if:
          - nonce already seen (replay attack)
          - timestamp too old (> NONCE_EXPIRY_SEC)
          - timestamp in the future (clock manipulation)
        Time complexity: O(1) avg (dict lookup)
        """
        now = time.time()
        # Reject stale or future timestamps
        if abs(now - timestamp) > NONCE_EXPIRY_SEC:
            return False
        # Reject replayed nonces
        if nonce in self._seen_nonces:
            return False
        self._seen_nonces[nonce] = timestamp
        self._cleanup()
        return True

    def _cleanup(self):
        """Remove expired nonces. Keeps memory bounded."""
        now = time.time()
        expired = [n for n, ts in self._seen_nonces.items()
                   if now - ts > NONCE_EXPIRY_SEC]
        for n in expired:
            del self._seen_nonces[n]

    def seen_count(self) -> int:
        return len(self._seen_nonces)


# ── DoS Rate Limiter (Token Bucket) ───────────────────────────────────────────

class RateLimiter:
    """
    Token bucket DoS rate limiter per user.
    Allows burst up to MAX_MSG_PER_MIN, refills at 1 token/2 seconds.
    Blocks users who exceed the limit.
    """

    def __init__(self, max_tokens: int = MAX_MSG_PER_MIN, refill_rate: float = 0.5):
        self._max = max_tokens
        self._refill = refill_rate          # tokens per second
        self._buckets: dict = {}            # username → (tokens, last_time)

    def _get_bucket(self, username: str) -> tuple:
        if username not in self._buckets:
            self._buckets[username] = (float(self._max), time.time())
        return self._buckets[username]

    def is_allowed(self, username: str) -> bool:
        """
        Check and consume one token for username.
        Returns True if allowed, False if rate limit exceeded (DoS).
        Time complexity: O(1)
        """
        tokens, last = self._get_bucket(username)
        now = time.time()
        # Refill tokens based on elapsed time
        elapsed = now - last
        tokens = min(float(self._max), tokens + elapsed * self._refill)
        if tokens >= 1.0:
            self._buckets[username] = (tokens - 1.0, now)
            return True
        else:
            self._buckets[username] = (tokens, now)
            return False

    def reset(self, username: str) -> None:
        """Reset bucket for a user (e.g., after unblocking)."""
        if username in self._buckets:
            del self._buckets[username]

    def get_tokens(self, username: str) -> float:
        """Return current token count for user."""
        tokens, last = self._get_bucket(username)
        now = time.time()
        elapsed = now - last
        return min(float(self._max), tokens + elapsed * self._refill)


# ── Session Token Management ──────────────────────────────────────────────────

def generate_session_token() -> str:
    """Generate a cryptographically secure session token."""
    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def validate_token_format(token: str) -> bool:
    """Basic token format validation."""
    return isinstance(token, str) and len(token) >= 20


# ── Key Storage Helper ────────────────────────────────────────────────────────

def save_key_to_file(key: bytes, path: str, password: str) -> None:
    """
    Save Fernet key to file, encrypted with user password.
    Data at rest protection: key file is itself encrypted.
    """
    salt = os.urandom(SALT_BYTES)
    enc_key = derive_key(password, salt)
    f = Fernet(enc_key)
    encrypted = f.encrypt(key)
    with open(path, "wb") as fp:
        fp.write(salt + b"\n" + encrypted)


def load_key_from_file(path: str, password: str) -> bytes:
    """Load and decrypt a stored Fernet key."""
    with open(path, "rb") as fp:
        data = fp.read()
    salt, encrypted = data.split(b"\n", 1)
    enc_key = derive_key(password, salt)
    f = Fernet(enc_key)
    return f.decrypt(encrypted)
