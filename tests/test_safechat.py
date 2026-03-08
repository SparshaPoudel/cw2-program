"""
SafeChat — Full Test Suite
75 tests: Unit tests for all modules + Integration tests for combined workflows.
Run: python -m unittest discover -s tests -v
"""
import unittest
import os
import sys
import json
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.linked_list import MessageList, MessageNode
from core.hash_map    import HashMap
from core.graph       import UserGraph, UserNode
from core.security    import (
    hash_password, verify_password,
    generate_master_key, encrypt_message, decrypt_message,
    sign_message, verify_signature,
    ReplayProtector, RateLimiter,
    generate_session_token, validate_token_format,
    derive_key, encrypt_database_field, decrypt_database_field,
)
from storage.database import Database, FileExport


# ══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS — Doubly Linked List
# ══════════════════════════════════════════════════════════════════════════════

class TestMessageList(unittest.TestCase):

    def setUp(self):
        self.ml = MessageList()

    def test_initial_empty(self):
        self.assertEqual(len(self.ml), 0)
        self.assertIsNone(self.ml.head)
        self.assertIsNone(self.ml.tail)

    def test_prepend_single(self):
        self.ml.prepend(1, "alice", "bob", "hello", "12:00")
        self.assertEqual(len(self.ml), 1)
        self.assertEqual(self.ml.head.content, "hello")

    def test_prepend_updates_head(self):
        self.ml.prepend(1, "alice", "bob", "first", "12:00")
        self.ml.prepend(2, "alice", "bob", "second", "12:01")
        self.assertEqual(self.ml.head.content, "second")
        self.assertEqual(self.ml.tail.content, "first")

    def test_append_single(self):
        self.ml.append(1, "alice", "bob", "hi", "12:00")
        self.assertEqual(self.ml.tail.content, "hi")

    def test_append_updates_tail(self):
        self.ml.append(1, "alice", "bob", "first", "12:00")
        self.ml.append(2, "alice", "bob", "second", "12:01")
        self.assertEqual(self.ml.tail.content, "second")
        self.assertEqual(self.ml.head.content, "first")

    def test_size_increments(self):
        for i in range(5):
            self.ml.append(i, "alice", "bob", f"msg{i}", "12:00")
        self.assertEqual(len(self.ml), 5)

    def test_search_by_sender(self):
        self.ml.append(1, "alice", "bob", "hi",    "12:00")
        self.ml.append(2, "bob",   "alice", "hey", "12:01")
        self.ml.append(3, "alice", "bob", "sup",   "12:02")
        results = self.ml.search_by_sender("alice")
        self.assertEqual(len(results), 2)

    def test_search_by_sender_case_insensitive(self):
        self.ml.append(1, "Alice", "bob", "hi", "12:00")
        results = self.ml.search_by_sender("alice")
        self.assertEqual(len(results), 1)

    def test_search_by_keyword(self):
        self.ml.append(1, "alice", "bob", "hello world", "12:00")
        self.ml.append(2, "alice", "bob", "goodbye",     "12:01")
        results = self.ml.search_by_keyword("hello")
        self.assertEqual(len(results), 1)

    def test_get_conversation_both_directions(self):
        self.ml.append(1, "alice", "bob",   "hi bob",   "12:00")
        self.ml.append(2, "bob",   "alice", "hi alice", "12:01")
        self.ml.append(3, "carol", "alice", "hi",       "12:02")
        conv = self.ml.get_conversation("alice", "bob")
        self.assertEqual(len(conv), 2)

    def test_delete_by_id_head(self):
        n = self.ml.prepend(1, "alice", "bob", "delete me", "12:00")
        result = self.ml.delete_by_id(1)
        self.assertTrue(result)
        self.assertEqual(len(self.ml), 0)

    def test_delete_by_id_middle(self):
        self.ml.append(1, "a", "b", "first",  "12:00")
        self.ml.append(2, "a", "b", "middle", "12:01")
        self.ml.append(3, "a", "b", "last",   "12:02")
        self.ml.delete_by_id(2)
        self.assertEqual(len(self.ml), 2)
        self.assertEqual(self.ml.head.next.content, "last")

    def test_delete_nonexistent_returns_false(self):
        self.assertFalse(self.ml.delete_by_id(999))

    def test_to_list_order(self):
        self.ml.append(1, "a", "b", "first",  "12:00")
        self.ml.append(2, "a", "b", "second", "12:01")
        lst = self.ml.to_list()
        self.assertEqual(lst[0].content, "first")
        self.assertEqual(lst[1].content, "second")

    def test_clear(self):
        self.ml.append(1, "a", "b", "msg", "12:00")
        self.ml.clear()
        self.assertEqual(len(self.ml), 0)
        self.assertIsNone(self.ml.head)
        self.assertIsNone(self.ml.tail)

    def test_doubly_linked_prev_pointer(self):
        self.ml.append(1, "a", "b", "first",  "12:00")
        self.ml.append(2, "a", "b", "second", "12:01")
        self.assertIsNone(self.ml.head.prev)
        self.assertEqual(self.ml.tail.prev, self.ml.head)


# ══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS — Hash Map
# ══════════════════════════════════════════════════════════════════════════════

class TestHashMap(unittest.TestCase):

    def setUp(self):
        self.hm = HashMap()

    def test_insert_and_get(self):
        self.hm.insert("alice", {"role": "user"})
        self.assertEqual(self.hm.get("alice")["role"], "user")

    def test_get_nonexistent_returns_none(self):
        self.assertIsNone(self.hm.get("ghost"))

    def test_update_existing(self):
        self.hm.insert("alice", {"role": "user"})
        self.hm.insert("alice", {"role": "admin"})
        self.assertEqual(self.hm.get("alice")["role"], "admin")
        self.assertEqual(len(self.hm), 1)

    def test_delete_existing(self):
        self.hm.insert("alice", 1)
        self.assertTrue(self.hm.delete("alice"))
        self.assertIsNone(self.hm.get("alice"))

    def test_delete_nonexistent_returns_false(self):
        self.assertFalse(self.hm.delete("nobody"))

    def test_contains_true(self):
        self.hm.insert("bob", 42)
        self.assertTrue(self.hm.contains("bob"))

    def test_contains_false(self):
        self.assertFalse(self.hm.contains("nobody"))

    def test_keys_list(self):
        self.hm.insert("alice", 1)
        self.hm.insert("bob", 2)
        self.assertIn("alice", self.hm.keys())
        self.assertIn("bob", self.hm.keys())

    def test_values_list(self):
        self.hm.insert("alice", 99)
        self.assertIn(99, self.hm.values())

    def test_size_tracking(self):
        for i in range(50):
            self.hm.insert(f"user{i}", i)
        self.assertEqual(len(self.hm), 50)

    def test_collision_resolution(self):
        hm = HashMap(size=4)
        for i in range(30):
            hm.insert(f"key_{i}", i * 5)
        for i in range(30):
            self.assertEqual(hm.get(f"key_{i}"), i * 5)

    def test_delete_reduces_size(self):
        self.hm.insert("a", 1)
        self.hm.insert("b", 2)
        self.hm.delete("a")
        self.assertEqual(len(self.hm), 1)


# ══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS — User Graph
# ══════════════════════════════════════════════════════════════════════════════

class TestUserGraph(unittest.TestCase):

    def setUp(self):
        self.g = UserGraph()

    def test_add_user(self):
        self.g.add_user("alice", "Alice A")
        self.assertEqual(self.g.node_count(), 1)

    def test_add_duplicate_user(self):
        self.g.add_user("alice")
        self.g.add_user("alice")
        self.assertEqual(self.g.node_count(), 1)

    def test_get_user(self):
        self.g.add_user("alice", "Alice")
        node = self.g.get_user("alice")
        self.assertEqual(node.username, "alice")
        self.assertEqual(node.display_name, "Alice")

    def test_get_nonexistent_user(self):
        self.assertIsNone(self.g.get_user("ghost"))

    def test_add_conversation_edge(self):
        self.g.add_user("alice")
        self.g.add_user("bob")
        self.g.add_conversation("alice", "bob")
        self.assertEqual(self.g.edge_count(), 1)

    def test_conversation_is_undirected(self):
        self.g.add_user("alice")
        self.g.add_user("bob")
        self.g.add_conversation("alice", "bob")
        self.assertIn("bob",   self.g.get_contacts("alice"))
        self.assertIn("alice", self.g.get_contacts("bob"))

    def test_no_duplicate_edges(self):
        self.g.add_user("alice")
        self.g.add_user("bob")
        self.g.add_conversation("alice", "bob")
        self.g.add_conversation("alice", "bob")
        self.assertEqual(self.g.edge_count(), 1)

    def test_bfs_traversal(self):
        for u in ["alice", "bob", "carol"]:
            self.g.add_user(u)
        self.g.add_conversation("alice", "bob")
        self.g.add_conversation("bob", "carol")
        result = self.g.bfs_contacts("alice")
        self.assertIn("alice", result)
        self.assertIn("bob",   result)
        self.assertIn("carol", result)

    def test_bfs_unknown_user(self):
        self.assertEqual(self.g.bfs_contacts("nobody"), [])

    def test_block_and_unblock(self):
        self.g.add_user("alice")
        self.g.block_user("alice")
        self.assertTrue(self.g.is_blocked("alice"))
        self.g.unblock_user("alice")
        self.assertFalse(self.g.is_blocked("alice"))

    def test_increment_messages(self):
        self.g.add_user("alice")
        self.g.increment_messages("alice")
        self.g.increment_messages("alice")
        self.assertEqual(self.g.get_user("alice").message_count, 2)

    def test_remove_user(self):
        self.g.add_user("alice")
        self.g.add_user("bob")
        self.g.add_conversation("alice", "bob")
        result = self.g.remove_user("alice")
        self.assertTrue(result)
        self.assertEqual(self.g.node_count(), 1)
        self.assertNotIn("alice", self.g.get_contacts("bob"))

    def test_all_users(self):
        self.g.add_user("alice")
        self.g.add_user("bob")
        self.assertEqual(len(self.g.all_users()), 2)


# ══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS — Security Engine
# ══════════════════════════════════════════════════════════════════════════════

class TestPasswordHashing(unittest.TestCase):

    def test_hash_returns_string(self):
        h = hash_password("password123")
        self.assertIsInstance(h, str)

    def test_hash_contains_salt_and_hash(self):
        h = hash_password("password123")
        self.assertIn(":", h)

    def test_verify_correct_password(self):
        h = hash_password("MySecret99")
        self.assertTrue(verify_password("MySecret99", h))

    def test_verify_wrong_password(self):
        h = hash_password("MySecret99")
        self.assertFalse(verify_password("WrongPass", h))

    def test_two_hashes_differ(self):
        h1 = hash_password("same")
        h2 = hash_password("same")
        self.assertNotEqual(h1, h2)   # different salts

    def test_empty_password_hash(self):
        h = hash_password("")
        self.assertTrue(verify_password("", h))


class TestEncryption(unittest.TestCase):

    def setUp(self):
        self.key = generate_master_key()

    def test_encrypt_decrypt_roundtrip(self):
        plain = "Hello, SecureWorld!"
        ct = encrypt_message(plain, self.key)
        self.assertEqual(decrypt_message(ct, self.key), plain)

    def test_ciphertext_differs_from_plaintext(self):
        plain = "Hello"
        ct = encrypt_message(plain, self.key)
        self.assertNotEqual(ct, plain)

    def test_two_encryptions_differ(self):
        ct1 = encrypt_message("same", self.key)
        ct2 = encrypt_message("same", self.key)
        self.assertNotEqual(ct1, ct2)

    def test_wrong_key_raises_error(self):
        ct = encrypt_message("secret", self.key)
        wrong_key = generate_master_key()
        with self.assertRaises(ValueError):
            decrypt_message(ct, wrong_key)

    def test_tampered_ciphertext_raises_error(self):
        ct = encrypt_message("secret", self.key)
        tampered = ct[:-4] + "XXXX"
        with self.assertRaises(ValueError):
            decrypt_message(tampered, self.key)

    def test_database_field_roundtrip(self):
        key = generate_master_key()
        enc = encrypt_database_field("sensitive data", key)
        dec = decrypt_database_field(enc, key)
        self.assertEqual(dec, "sensitive data")


class TestHMAC(unittest.TestCase):

    SECRET = b"test-secret"

    def test_sign_returns_hex_string(self):
        sig = sign_message("payload", self.SECRET)
        self.assertIsInstance(sig, str)
        self.assertEqual(len(sig), 64)   # SHA256 hex

    def test_verify_valid_signature(self):
        sig = sign_message("data", self.SECRET)
        self.assertTrue(verify_signature("data", sig, self.SECRET))

    def test_verify_tampered_payload(self):
        sig = sign_message("original", self.SECRET)
        self.assertFalse(verify_signature("tampered", sig, self.SECRET))

    def test_verify_wrong_secret(self):
        sig = sign_message("data", self.SECRET)
        self.assertFalse(verify_signature("data", sig, b"wrong-secret"))

    def test_different_payloads_give_different_sigs(self):
        s1 = sign_message("payload1", self.SECRET)
        s2 = sign_message("payload2", self.SECRET)
        self.assertNotEqual(s1, s2)


class TestReplayProtector(unittest.TestCase):

    def setUp(self):
        self.rp = ReplayProtector()

    def test_fresh_nonce_accepted(self):
        nonce = self.rp.generate_nonce()
        self.assertTrue(self.rp.validate_and_consume(nonce, time.time()))

    def test_replayed_nonce_rejected(self):
        nonce = self.rp.generate_nonce()
        ts = time.time()
        self.rp.validate_and_consume(nonce, ts)
        self.assertFalse(self.rp.validate_and_consume(nonce, ts))

    def test_expired_timestamp_rejected(self):
        nonce = self.rp.generate_nonce()
        old_ts = time.time() - 400
        self.assertFalse(self.rp.validate_and_consume(nonce, old_ts))

    def test_future_timestamp_rejected(self):
        nonce = self.rp.generate_nonce()
        future_ts = time.time() + 400
        self.assertFalse(self.rp.validate_and_consume(nonce, future_ts))

    def test_unique_nonces_generated(self):
        n1 = self.rp.generate_nonce()
        n2 = self.rp.generate_nonce()
        self.assertNotEqual(n1, n2)

    def test_seen_count_increments(self):
        for _ in range(3):
            nonce = self.rp.generate_nonce()
            self.rp.validate_and_consume(nonce, time.time())
        self.assertEqual(self.rp.seen_count(), 3)


class TestRateLimiter(unittest.TestCase):

    def setUp(self):
        self.rl = RateLimiter(max_tokens=5, refill_rate=0.5)

    def test_first_requests_allowed(self):
        for _ in range(5):
            self.assertTrue(self.rl.is_allowed("alice"))

    def test_exceeding_limit_blocked(self):
        for _ in range(5):
            self.rl.is_allowed("alice")
        self.assertFalse(self.rl.is_allowed("alice"))

    def test_different_users_independent(self):
        for _ in range(5):
            self.rl.is_allowed("alice")
        self.assertFalse(self.rl.is_allowed("alice"))
        self.assertTrue(self.rl.is_allowed("bob"))

    def test_reset_restores_tokens(self):
        for _ in range(5):
            self.rl.is_allowed("alice")
        self.rl.reset("alice")
        self.assertTrue(self.rl.is_allowed("alice"))

    def test_get_tokens_returns_float(self):
        tokens = self.rl.get_tokens("alice")
        self.assertIsInstance(tokens, float)

    def test_tokens_do_not_exceed_max(self):
        tokens = self.rl.get_tokens("newuser")
        self.assertLessEqual(tokens, 5.0)


class TestSessionToken(unittest.TestCase):

    def test_token_generated(self):
        t = generate_session_token()
        self.assertIsInstance(t, str)
        self.assertGreater(len(t), 20)

    def test_tokens_are_unique(self):
        tokens = {generate_session_token() for _ in range(100)}
        self.assertEqual(len(tokens), 100)

    def test_valid_format_accepted(self):
        t = generate_session_token()
        self.assertTrue(validate_token_format(t))

    def test_short_string_invalid_format(self):
        self.assertFalse(validate_token_format("short"))


# ══════════════════════════════════════════════════════════════════════════════
# UNIT TESTS — Database
# ══════════════════════════════════════════════════════════════════════════════

class TestDatabase(unittest.TestCase):

    def setUp(self):
        key = generate_master_key()
        self.db = Database(":memory:", enc_key=key)

    def test_create_user(self):
        ok = self.db.create_user("alice", "Alice", hash_password("pass"))
        self.assertTrue(ok)

    def test_create_duplicate_user_fails(self):
        self.db.create_user("alice", "Alice", hash_password("pass"))
        ok = self.db.create_user("alice", "Alice", hash_password("pass"))
        self.assertFalse(ok)

    def test_get_user_found(self):
        self.db.create_user("alice", "Alice A", hash_password("pass"))
        user = self.db.get_user("alice")
        self.assertIsNotNone(user)
        self.assertEqual(user["username"], "alice")

    def test_get_user_not_found(self):
        self.assertIsNone(self.db.get_user("nobody"))

    def test_get_user_display_name_decrypted(self):
        self.db.create_user("alice", "Alice Displayed", hash_password("pass"))
        user = self.db.get_user("alice")
        self.assertEqual(user["display_name"], "Alice Displayed")

    def test_save_and_retrieve_message(self):
        self.db.create_user("alice", "Alice", hash_password("p"))
        self.db.create_user("bob",   "Bob",   hash_password("p"))
        key = generate_master_key()
        ct  = encrypt_message("hello bob", key)
        sig = sign_message("alice:bob:nonce1", b"secret")
        self.db.save_message("alice", "bob", ct, "nonce1", sig, "12:00")
        msgs = self.db.get_conversation("alice", "bob")
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["sender"], "alice")

    def test_unread_count(self):
        self.db.create_user("alice", "A", hash_password("p"))
        self.db.create_user("bob",   "B", hash_password("p"))
        key = generate_master_key()
        ct  = encrypt_message("hey", key)
        self.db.save_message("alice", "bob", ct, "n1", "sig", "12:00")
        self.assertEqual(self.db.get_unread_count("bob"), 1)

    def test_mark_read(self):
        self.db.create_user("alice", "A", hash_password("p"))
        self.db.create_user("bob",   "B", hash_password("p"))
        key = generate_master_key()
        ct  = encrypt_message("hey", key)
        mid = self.db.save_message("alice", "bob", ct, "n2", "sig", "12:00")
        self.db.mark_read(mid)
        self.assertEqual(self.db.get_unread_count("bob"), 0)

    def test_delete_message_soft(self):
        self.db.create_user("alice", "A", hash_password("p"))
        self.db.create_user("bob",   "B", hash_password("p"))
        key = generate_master_key()
        ct  = encrypt_message("hey", key)
        mid = self.db.save_message("alice", "bob", ct, "n3", "sig", "12:00")
        ok  = self.db.delete_message(mid, "alice")
        self.assertTrue(ok)
        msgs = self.db.get_conversation("alice", "bob")
        self.assertEqual(len(msgs), 0)

    def test_delete_message_wrong_user_fails(self):
        self.db.create_user("alice", "A", hash_password("p"))
        self.db.create_user("bob",   "B", hash_password("p"))
        key = generate_master_key()
        ct  = encrypt_message("hey", key)
        mid = self.db.save_message("alice", "bob", ct, "n4", "sig", "12:00")
        ok  = self.db.delete_message(mid, "bob")
        self.assertFalse(ok)

    def test_audit_log(self):
        self.db.log_action("alice", "TEST", "testing audit")
        log = self.db.get_audit_log()
        self.assertGreater(len(log), 0)
        self.assertEqual(log[0]["action"], "TEST")

    def test_get_stats(self):
        stats = self.db.get_stats()
        self.assertIn("users", stats)
        self.assertIn("messages", stats)

    def test_create_and_validate_session(self):
        self.db.create_user("alice", "A", hash_password("p"))
        token = generate_session_token()
        self.db.create_session("alice", token)
        self.assertTrue(self.db.validate_session("alice", token))

    def test_invalid_session_token(self):
        self.db.create_user("alice", "A", hash_password("p"))
        self.assertFalse(self.db.validate_session("alice", "bad-token"))


class TestFileExport(unittest.TestCase):

    def setUp(self):
        self.fe = FileExport()

    def test_export_creates_file(self):
        path = self.fe.export_audit([], {"users": 1})
        self.assertTrue(os.path.exists(path))
        os.remove(path)

    def test_export_valid_json(self):
        path = self.fe.export_audit([{"action": "TEST"}], {"users": 2})
        with open(path) as f:
            data = json.load(f)
        self.assertEqual(data["tool"], "SafeChat")
        os.remove(path)

    def test_export_no_plaintext_messages(self):
        path = self.fe.export_audit([], {})
        with open(path) as f:
            content = f.read()
        self.assertIn("NOT exported", content)
        os.remove(path)

    def test_unique_filenames(self):
        p1 = self.fe.export_audit([], {})
        time.sleep(1)
        p2 = self.fe.export_audit([], {})
        self.assertNotEqual(p1, p2)
        os.remove(p1)
        os.remove(p2)


# ══════════════════════════════════════════════════════════════════════════════
# INTEGRATION TESTS
# ══════════════════════════════════════════════════════════════════════════════

class TestIntegration_RegisterAndLogin(unittest.TestCase):
    """Integration: full register → login → session validation flow."""

    def setUp(self):
        self.key = generate_master_key()
        self.db  = Database(":memory:", enc_key=self.key)

    def test_register_then_login_success(self):
        ph = hash_password("StrongPass1!")
        self.db.create_user("alice", "Alice", ph)
        user = self.db.get_user("alice")
        self.assertIsNotNone(user)
        ok = verify_password("StrongPass1!", user["password_hash"])
        self.assertTrue(ok)

    def test_wrong_password_rejected(self):
        ph = hash_password("StrongPass1!")
        self.db.create_user("alice", "Alice", ph)
        user = self.db.get_user("alice")
        ok = verify_password("WrongPassword", user["password_hash"])
        self.assertFalse(ok)

    def test_session_created_on_login(self):
        ph = hash_password("Pass1234!")
        self.db.create_user("bob", "Bob", ph)
        token = generate_session_token()
        self.db.update_last_login("bob", token)
        self.db.create_session("bob", token)
        self.assertTrue(self.db.validate_session("bob", token))

    def test_logout_invalidates_session(self):
        ph = hash_password("Pass1234!")
        self.db.create_user("bob", "Bob", ph)
        token = generate_session_token()
        self.db.create_session("bob", token)
        self.db.invalidate_session("bob")
        # Token still in sessions table but user record cleared
        user = self.db.get_user("bob")
        self.assertIsNone(user["session_token"])


class TestIntegration_SendAndReceiveMessage(unittest.TestCase):
    """Integration: encrypt → sign → save → retrieve → verify → decrypt."""

    def setUp(self):
        self.key    = generate_master_key()
        self.db     = Database(":memory:", enc_key=self.key)
        self.replay = ReplayProtector()
        self.rl     = RateLimiter()
        self.db.create_user("alice", "Alice", hash_password("pass"))
        self.db.create_user("bob",   "Bob",   hash_password("pass"))

    def _send(self, sender, recipient, text):
        # DoS check
        self.assertTrue(self.rl.is_allowed(sender))
        # Replay nonce
        nonce = self.replay.generate_nonce()
        self.assertTrue(self.replay.validate_and_consume(nonce, time.time()))
        # Encrypt
        ct = encrypt_message(text, self.key)
        # Sign
        payload = f"{sender}:{recipient}:{nonce}"
        sig = sign_message(payload, b"safechat-hmac-secret-key-2026")
        # Save
        mid = self.db.save_message(sender, recipient, ct, nonce, sig, "12:00")
        return mid, nonce, sig

    def test_full_send_receive_roundtrip(self):
        mid, nonce, sig = self._send("alice", "bob", "Hello Bob!")
        msgs = self.db.get_conversation("alice", "bob")
        self.assertEqual(len(msgs), 1)
        plain = decrypt_message(msgs[0]["content_encrypted"], self.key)
        self.assertEqual(plain, "Hello Bob!")

    def test_hmac_verified_on_receive(self):
        mid, nonce, sig = self._send("alice", "bob", "safe message")
        msgs = self.db.get_conversation("alice", "bob")
        payload = f"alice:bob:{msgs[0]['nonce']}"
        ok = verify_signature(payload, msgs[0]["hmac_signature"],
                              b"safechat-hmac-secret-key-2026")
        self.assertTrue(ok)

    def test_tampered_message_fails_hmac(self):
        mid, nonce, sig = self._send("alice", "bob", "real message")
        msgs = self.db.get_conversation("alice", "bob")
        # Simulate MITM changing payload
        ok = verify_signature("tampered:payload", msgs[0]["hmac_signature"],
                              b"safechat-hmac-secret-key-2026")
        self.assertFalse(ok)

    def test_tampered_ciphertext_fails_decrypt(self):
        mid, nonce, sig = self._send("alice", "bob", "secret")
        msgs = self.db.get_conversation("alice", "bob")
        tampered = msgs[0]["content_encrypted"][:-4] + "XXXX"
        with self.assertRaises(ValueError):
            decrypt_message(tampered, self.key)

    def test_replay_attack_blocked(self):
        nonce = self.replay.generate_nonce()
        ts = time.time()
        self.assertTrue(self.replay.validate_and_consume(nonce, ts))
        self.assertFalse(self.replay.validate_and_consume(nonce, ts))

    def test_dos_rate_limit_triggers(self):
        rl = RateLimiter(max_tokens=3, refill_rate=0.1)
        for _ in range(3):
            self.assertTrue(rl.is_allowed("attacker"))
        self.assertFalse(rl.is_allowed("attacker"))

    def test_audit_log_records_send(self):
        self.db.log_action("alice", "MSG_SENT", "To: bob")
        log = self.db.get_audit_log()
        actions = [r["action"] for r in log]
        self.assertIn("MSG_SENT", actions)


class TestIntegration_GraphAndCache(unittest.TestCase):
    """Integration: graph + hashmap work together during messaging flow."""

    def setUp(self):
        self.graph = UserGraph()
        self.cache = HashMap()

    def test_users_added_to_graph_and_cache(self):
        for name in ["alice", "bob", "carol"]:
            self.graph.add_user(name)
            self.cache.insert(name, {"username": name})
        self.assertEqual(self.graph.node_count(), 3)
        self.assertEqual(len(self.cache), 3)

    def test_conversation_edge_added_on_message(self):
        self.graph.add_user("alice")
        self.graph.add_user("bob")
        self.graph.add_conversation("alice", "bob")
        self.assertIn("bob", self.graph.get_contacts("alice"))

    def test_bfs_finds_indirect_contact(self):
        for name in ["alice", "bob", "carol"]:
            self.graph.add_user(name)
        self.graph.add_conversation("alice", "bob")
        self.graph.add_conversation("bob", "carol")
        result = self.graph.bfs_contacts("alice")
        self.assertIn("carol", result)

    def test_cache_updated_after_login(self):
        self.cache.insert("alice", {"role": "user"})
        self.cache.insert("alice", {"role": "admin"})
        self.assertEqual(self.cache.get("alice")["role"], "admin")


if __name__ == "__main__":
    unittest.main(verbosity=2)
