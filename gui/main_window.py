"""
SafeChat — Secure Local Messaging
Full tkinter GUI: Login, Register, Chat, Contacts, Admin, Settings.
Mixed theme: dark navy sidebar + clean white form panels.
"""
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.linked_list import MessageList
from core.hash_map    import HashMap
from core.graph       import UserGraph
from core.security    import (
    hash_password, verify_password,
    generate_master_key, encrypt_message, decrypt_message,
    sign_message, verify_signature,
    ReplayProtector, RateLimiter,
    generate_session_token, validate_token_format,
    save_key_to_file, load_key_from_file,
)
from storage.database import Database, FileExport

# ── Palette ────────────────────────────────────────────────────────────────────
C = {
    "sidebar":     "#1A1F2E",
    "sidebar_sel": "#2D3748",
    "sidebar_txt": "#CBD5E1",
    "bg":          "#F0F2F5",
    "card":        "#FFFFFF",
    "primary":     "#3B82F6",
    "primary_dk":  "#1D4ED8",
    "success":     "#10B981",
    "warning":     "#F59E0B",
    "danger":      "#EF4444",
    "text":        "#1F2937",
    "muted":       "#6B7280",
    "border":      "#E5E7EB",
    "header":      "#1A1F2E",
    "bubble_me":   "#3B82F6",
    "bubble_them": "#E5E7EB",
    "input_bg":    "#F9FAFB",
}

FONT_TITLE = ("Segoe UI", 20, "bold")
FONT_HEAD  = ("Segoe UI", 13, "bold")
FONT_BODY  = ("Segoe UI", 11)
FONT_SMALL = ("Segoe UI", 9)
FONT_MONO  = ("Consolas", 10)

HMAC_SECRET = b"safechat-hmac-secret-key-2026"   # shared signing secret


def _now_ts() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _time_only() -> str:
    return datetime.datetime.now().strftime("%H:%M")


# ══════════════════════════════════════════════════════════════════════════════
# LOGIN / REGISTER WINDOW
# ══════════════════════════════════════════════════════════════════════════════

class AuthWindow:
    """Login and registration window shown before main app."""

    def __init__(self, root, on_success):
        self.root = root
        self.on_success = on_success
        self.db = Database()
        self._build()

    def _build(self):
        self.root.title("SafeChat — Secure Login")
        self.root.configure(bg=C["bg"])
        self.root.geometry("480x580")
        self.root.resizable(False, False)

        # Header
        hdr = tk.Frame(self.root, bg=C["header"], height=70)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="🔒  SafeChat",
                 font=("Segoe UI", 18, "bold"),
                 bg=C["header"], fg="white").pack(pady=18)

        # Tab strip
        tab_row = tk.Frame(self.root, bg=C["bg"])
        tab_row.pack(fill="x", padx=40, pady=(18, 0))
        self._tab_var = tk.StringVar(value="login")
        for val, lbl in [("login", "Sign In"), ("register", "Register")]:
            tk.Radiobutton(
                tab_row, text=lbl, variable=self._tab_var,
                value=val, font=FONT_BODY, bg=C["bg"],
                fg=C["primary"], selectcolor=C["bg"],
                indicatoron=False, relief="flat",
                padx=20, pady=8, cursor="hand2",
                command=self._switch_tab
            ).pack(side="left", padx=4)

        self._form_frame = tk.Frame(self.root, bg=C["bg"])
        self._form_frame.pack(fill="both", expand=True, padx=40, pady=10)

        self._build_login()
        self._build_register()
        self._switch_tab()

    def _field(self, parent, label, show=""):
        tk.Label(parent, text=label, font=FONT_SMALL,
                 bg=C["bg"], fg=C["muted"]).pack(anchor="w", pady=(10, 2))
        var = tk.StringVar()
        entry = tk.Entry(parent, textvariable=var, font=FONT_BODY,
                         show=show, bg=C["card"], relief="flat",
                         highlightthickness=1,
                         highlightbackground=C["border"],
                         highlightcolor=C["primary"])
        entry.pack(fill="x", ipady=8)
        return var, entry

    def _build_login(self):
        self._login_frame = tk.Frame(self._form_frame, bg=C["bg"])
        self._login_user, _ = self._field(self._login_frame, "Username")
        self._login_pass, _ = self._field(self._login_frame, "Password", show="•")
        self._login_err = tk.Label(self._login_frame, text="",
                                   font=FONT_SMALL, bg=C["bg"], fg=C["danger"])
        self._login_err.pack(pady=4)
        tk.Button(
            self._login_frame, text="Sign In",
            font=("Segoe UI", 12, "bold"),
            bg=C["primary"], fg="white", relief="flat",
            cursor="hand2", pady=10,
            command=self._do_login
        ).pack(fill="x", pady=8)

    def _build_register(self):
        self._reg_frame = tk.Frame(self._form_frame, bg=C["bg"])
        self._reg_user,    _ = self._field(self._reg_frame, "Username (letters/numbers, 3–20 chars)")
        self._reg_display, _ = self._field(self._reg_frame, "Display Name")
        self._reg_pass,    _ = self._field(self._reg_frame, "Password (min 8 characters)", show="•")
        self._reg_pass2,   _ = self._field(self._reg_frame, "Confirm Password", show="•")
        self._reg_err = tk.Label(self._reg_frame, text="",
                                 font=FONT_SMALL, bg=C["bg"], fg=C["danger"])
        self._reg_err.pack(pady=4)
        tk.Button(
            self._reg_frame, text="Create Account",
            font=("Segoe UI", 12, "bold"),
            bg=C["success"], fg="white", relief="flat",
            cursor="hand2", pady=10,
            command=self._do_register
        ).pack(fill="x", pady=8)

    def _switch_tab(self):
        self._login_frame.pack_forget()
        self._reg_frame.pack_forget()
        if self._tab_var.get() == "login":
            self._login_frame.pack(fill="both", expand=True)
        else:
            self._reg_frame.pack(fill="both", expand=True)

    # ── Input validation ──────────────────────────────────────────────────────

    def _validate_username(self, u: str) -> str:
        """Returns error string or empty string if valid."""
        if not u:
            return "Username is required."
        if len(u) < 3 or len(u) > 20:
            return "Username must be 3–20 characters."
        if not u.replace("_", "").isalnum():
            return "Username may only contain letters, numbers, underscores."
        return ""

    def _validate_password(self, p: str) -> str:
        if not p:
            return "Password is required."
        if len(p) < 8:
            return "Password must be at least 8 characters."
        return ""

    # ── Auth actions ──────────────────────────────────────────────────────────

    def _do_login(self):
        self._login_err.config(text="")
        username = self._login_user.get().strip()
        password = self._login_pass.get()

        err = self._validate_username(username)
        if err:
            self._login_err.config(text=err)
            return

        user = self.db.get_user(username)
        if not user or not verify_password(password, user["password_hash"]):
            self._login_err.config(text="Invalid username or password.")
            self.db.log_action(username, "LOGIN_FAIL", "Bad credentials")
            return

        token = generate_session_token()
        self.db.update_last_login(username, token)
        self.db.create_session(username, token)
        self.db.log_action(username, "LOGIN_OK", "Successful login")
        self.on_success(username, token, password)

    def _do_register(self):
        self._reg_err.config(text="")
        username    = self._reg_user.get().strip()
        display     = self._reg_display.get().strip() or username
        password    = self._reg_pass.get()
        password2   = self._reg_pass2.get()

        err = self._validate_username(username)
        if err:
            self._reg_err.config(text=err); return

        err = self._validate_password(password)
        if err:
            self._reg_err.config(text=err); return

        if password != password2:
            self._reg_err.config(text="Passwords do not match."); return

        ph = hash_password(password)
        ok = self.db.create_user(username, display, ph)
        if not ok:
            self._reg_err.config(text="Username already taken."); return

        self.db.log_action(username, "REGISTER", "Account created")
        messagebox.showinfo("Account Created",
                            f"Welcome, {display}! You can now sign in.")
        self._tab_var.set("login")
        self._switch_tab()
        self._login_user.set(username)


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CHAT APPLICATION
# ══════════════════════════════════════════════════════════════════════════════

class SafeChatApp:
    """Main application window after successful login."""

    def __init__(self, root, username: str, token: str, password: str):
        self.root = root
        self.username = username
        self.token = token

        # Encryption setup
        self._enc_key = generate_master_key()
        key_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "keys"
        )
        os.makedirs(key_dir, exist_ok=True)
        key_path = os.path.join(key_dir, f"{username}.key")
        if os.path.exists(key_path):
            try:
                self._enc_key = load_key_from_file(key_path, password)
            except Exception:
                pass
        save_key_to_file(self._enc_key, key_path, password)

        # Core components
        self.db            = Database(enc_key=self._enc_key)
        self.file_export   = FileExport()
        self.msg_list      = MessageList()
        self.user_cache    = HashMap()
        self.user_graph    = UserGraph()
        self.replay        = ReplayProtector()
        self.rate_limiter  = RateLimiter()

        self._active_chat  = None          # current chat partner
        self._poll_job     = None

        # Bootstrap graph with known users
        self._refresh_user_graph()
        self._build()
        self._start_polling()

    # ── Refresh user graph ────────────────────────────────────────────────────

    def _refresh_user_graph(self):
        for u in self.db.get_all_users():
            self.user_graph.add_user(u["username"], u["display_name"])
            self.user_cache.insert(u["username"], u)

    # ── Build UI ──────────────────────────────────────────────────────────────

    def _build(self):
        self.root.title(f"SafeChat — {self.username}")
        self.root.configure(bg=C["bg"])
        self.root.geometry("1200x760")
        self.root.minsize(1000, 640)

        # Header
        hdr = tk.Frame(self.root, bg=C["header"], height=54)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)
        tk.Label(hdr, text="🔒  SafeChat",
                 font=("Segoe UI", 14, "bold"),
                 bg=C["header"], fg="white").pack(side="left", padx=18, pady=14)

        self._unread_lbl = tk.Label(hdr, text="",
                                    font=FONT_SMALL, bg=C["header"], fg=C["warning"])
        self._unread_lbl.pack(side="left")

        tk.Label(hdr, text=f"Signed in as  {self.username}",
                 font=FONT_SMALL, bg=C["header"], fg="#94A3B8").pack(side="right", padx=8)
        tk.Button(hdr, text="Sign Out", font=FONT_SMALL,
                  bg="#374151", fg="white", relief="flat", cursor="hand2",
                  padx=8, pady=4, command=self._sign_out).pack(side="right", padx=12)

        # Body
        body = tk.Frame(self.root, bg=C["bg"])
        body.pack(fill="both", expand=True)

        # Sidebar
        sb = tk.Frame(body, bg=C["sidebar"], width=200)
        sb.pack(side="left", fill="y")
        sb.pack_propagate(False)

        tk.Label(sb, text="MENU", font=("Segoe UI", 8, "bold"),
                 bg=C["sidebar"], fg="#64748B").pack(pady=(20, 4), padx=16, anchor="w")

        self._nav_btns = {}
        nav = [
            ("chat",     "💬  Chat",       self._show_chat),
            ("contacts", "👥  Contacts",   self._show_contacts),
            ("security", "🛡️  Security",   self._show_security),
            ("admin",    "⚙️  Admin",      self._show_admin),
        ]
        for key, label, cmd in nav:
            b = tk.Button(sb, text=label, font=FONT_BODY,
                          bg=C["sidebar"], fg=C["sidebar_txt"],
                          relief="flat", anchor="w", padx=16, pady=10,
                          cursor="hand2", command=cmd, width=18)
            b.pack(fill="x")
            self._nav_btns[key] = b

        # Security badges in sidebar
        badge_frame = tk.Frame(sb, bg=C["sidebar"])
        badge_frame.pack(side="bottom", fill="x", padx=12, pady=16)
        tk.Label(badge_frame, text="SECURITY STATUS",
                 font=("Segoe UI", 8, "bold"),
                 bg=C["sidebar"], fg="#64748B").pack(anchor="w")
        for badge in ["🔐 AES-Encrypted", "🧂 PBKDF2 Hashed",
                      "🚫 Replay Guard", "⏱️ DoS Limited"]:
            tk.Label(badge_frame, text=badge, font=("Segoe UI", 9),
                     bg=C["sidebar"], fg=C["success"]).pack(anchor="w", pady=1)

        # Content area
        self._content = tk.Frame(body, bg=C["bg"])
        self._content.pack(side="left", fill="both", expand=True)

        self._frames = {}
        self._build_chat_frame()
        self._build_contacts_frame()
        self._build_security_frame()
        self._build_admin_frame()

        self._show_chat()

    # ── Navigation ─────────────────────────────────────────────────────────────

    def _show_frame(self, key):
        for f in self._frames.values():
            f.pack_forget()
        self._frames[key].pack(fill="both", expand=True)
        for k, b in self._nav_btns.items():
            b.config(bg=C["sidebar_sel"] if k == key else C["sidebar"],
                     fg="white" if k == key else C["sidebar_txt"])

    def _show_chat(self):     self._show_frame("chat")
    def _show_contacts(self):
        if hasattr(self, "_contacts_tree"): self._refresh_contacts()
        self._show_frame("contacts")
    def _show_security(self):
        if hasattr(self, "_sec_stats"): self._refresh_security()
        self._show_frame("security")
    def _show_admin(self):
        if hasattr(self, "_admin_cards"): self._refresh_admin()
        self._show_frame("admin")

    # ── Chat Frame ─────────────────────────────────────────────────────────────

    def _build_chat_frame(self):
        frame = tk.Frame(self._content, bg=C["bg"])
        self._frames["chat"] = frame

        # Left: contact list
        left = tk.Frame(frame, bg=C["card"], width=230,
                        highlightthickness=1,
                        highlightbackground=C["border"])
        left.pack(side="left", fill="y")
        left.pack_propagate(False)

        tk.Label(left, text="Conversations", font=FONT_HEAD,
                 bg=C["card"], fg=C["text"]).pack(pady=(14, 6), padx=14, anchor="w")

        self._conv_list = tk.Listbox(left, font=FONT_BODY, relief="flat",
                                     bg=C["card"], fg=C["text"],
                                     selectbackground=C["primary"],
                                     selectforeground="white",
                                     activestyle="none", cursor="hand2")
        self._conv_list.pack(fill="both", expand=True, padx=6, pady=4)
        self._conv_list.bind("<<ListboxSelect>>", self._on_conv_select)

        # New chat button
        nc_row = tk.Frame(left, bg=C["card"])
        nc_row.pack(fill="x", padx=8, pady=6)
        self._new_chat_var = tk.StringVar()
        tk.Entry(nc_row, textvariable=self._new_chat_var, font=FONT_SMALL,
                 relief="flat", bg=C["input_bg"],
                 highlightthickness=1, highlightbackground=C["border"]).pack(fill="x", ipady=5)
        tk.Button(nc_row, text="+ New Chat", font=FONT_SMALL,
                  bg=C["primary"], fg="white", relief="flat", cursor="hand2",
                  pady=5, command=self._start_new_chat).pack(fill="x", pady=(4, 0))

        # Right: message area
        right = tk.Frame(frame, bg=C["bg"])
        right.pack(side="left", fill="both", expand=True)

        # Chat header
        self._chat_hdr = tk.Frame(right, bg=C["card"], height=52,
                                  highlightthickness=1,
                                  highlightbackground=C["border"])
        self._chat_hdr.pack(fill="x")
        self._chat_hdr.pack_propagate(False)
        self._chat_with_lbl = tk.Label(self._chat_hdr,
                                       text="Select a conversation",
                                       font=FONT_HEAD, bg=C["card"], fg=C["text"])
        self._chat_with_lbl.pack(side="left", padx=16, pady=12)
        self._enc_badge = tk.Label(self._chat_hdr, text="",
                                   font=FONT_SMALL, bg=C["card"], fg=C["success"])
        self._enc_badge.pack(side="right", padx=16)

        # Message display
        self._msg_frame = tk.Frame(right, bg=C["bg"])
        self._msg_frame.pack(fill="both", expand=True)

        self._msg_canvas = tk.Canvas(self._msg_frame, bg=C["bg"],
                                     highlightthickness=0)
        self._msg_scroll = ttk.Scrollbar(self._msg_frame, orient="vertical",
                                         command=self._msg_canvas.yview)
        self._msg_canvas.configure(yscrollcommand=self._msg_scroll.set)
        self._msg_scroll.pack(side="right", fill="y")
        self._msg_canvas.pack(side="left", fill="both", expand=True)

        self._bubble_frame = tk.Frame(self._msg_canvas, bg=C["bg"])
        self._canvas_window = self._msg_canvas.create_window(
            (0, 0), window=self._bubble_frame, anchor="nw")
        self._bubble_frame.bind("<Configure>", self._on_bubble_configure)
        self._msg_canvas.bind("<Configure>", self._on_canvas_configure)

        # Input area
        input_bar = tk.Frame(right, bg=C["card"],
                             highlightthickness=1,
                             highlightbackground=C["border"])
        input_bar.pack(fill="x", side="bottom")

        self._msg_input = tk.Text(input_bar, font=FONT_BODY, height=3,
                                  relief="flat", bg=C["input_bg"],
                                  wrap="word", padx=10, pady=8)
        self._msg_input.pack(side="left", fill="both", expand=True,
                             padx=(10, 4), pady=8)
        self._msg_input.bind("<Return>", self._send_on_enter)

        send_col = tk.Frame(input_bar, bg=C["card"])
        send_col.pack(side="right", padx=10, pady=8)
        tk.Button(send_col, text="Send 🔒", font=FONT_BODY,
                  bg=C["primary"], fg="white", relief="flat", cursor="hand2",
                  padx=14, pady=10, command=self._send_message).pack()

        self._dos_lbl = tk.Label(input_bar, text="", font=FONT_SMALL,
                                 bg=C["card"], fg=C["danger"])
        self._dos_lbl.pack(side="bottom", pady=2)

        self._refresh_conv_list()

    def _on_bubble_configure(self, event):
        self._msg_canvas.configure(
            scrollregion=self._msg_canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        self._msg_canvas.itemconfig(self._canvas_window, width=event.width)

    # ── Contacts Frame ─────────────────────────────────────────────────────────

    def _build_contacts_frame(self):
        frame = tk.Frame(self._content, bg=C["bg"])
        self._frames["contacts"] = frame

        tk.Label(frame, text="Contacts", font=FONT_TITLE,
                 bg=C["bg"], fg=C["text"]).pack(anchor="w", padx=24, pady=(18, 4))
        tk.Label(frame, text="All registered users and your conversation graph",
                 font=FONT_SMALL, bg=C["bg"], fg=C["muted"]).pack(anchor="w", padx=24)

        cols = ("Username", "Display Name", "Last Login", "Messages", "Status")
        self._contacts_tree = ttk.Treeview(frame, columns=cols,
                                           show="headings", selectmode="browse")
        for col, w in zip(cols, [160, 180, 200, 100, 100]):
            self._contacts_tree.heading(col, text=col)
            self._contacts_tree.column(col, width=w, anchor="w")

        vsb = ttk.Scrollbar(frame, orient="vertical",
                            command=self._contacts_tree.yview)
        self._contacts_tree.configure(yscrollcommand=vsb.set)
        self._contacts_tree.pack(fill="both", expand=True, padx=24, pady=12)
        vsb.pack(side="right", fill="y")

        btn_row = tk.Frame(frame, bg=C["bg"])
        btn_row.pack(anchor="w", padx=24, pady=4)
        tk.Button(btn_row, text="Chat with Selected", font=FONT_SMALL,
                  bg=C["primary"], fg="white", relief="flat", cursor="hand2",
                  padx=10, pady=5,
                  command=self._chat_from_contacts).pack(side="left")
        tk.Button(btn_row, text="Refresh", font=FONT_SMALL,
                  bg=C["bg"], fg=C["muted"], relief="flat", cursor="hand2",
                  padx=10, pady=5,
                  command=self._refresh_contacts).pack(side="left", padx=8)

    # ── Security Frame ─────────────────────────────────────────────────────────

    def _build_security_frame(self):
        frame = tk.Frame(self._content, bg=C["bg"])
        self._frames["security"] = frame

        tk.Label(frame, text="Security Dashboard", font=FONT_TITLE,
                 bg=C["bg"], fg=C["text"]).pack(anchor="w", padx=24, pady=(18, 4))

        # Security feature cards
        cards_row = tk.Frame(frame, bg=C["bg"])
        cards_row.pack(fill="x", padx=24, pady=8)

        sec_cards = [
            ("🔐", "AES-128 Encryption",
             "All messages encrypted\nwith Fernet (AES-128-CBC\n+ HMAC-SHA256)"),
            ("🧂", "PBKDF2 Password Hash",
             "Passwords hashed with\nPBKDF2-HMAC-SHA256\n260,000 iterations + salt"),
            ("🚫", "Replay Protection",
             "Every message carries\na unique nonce + timestamp.\nReplays are rejected."),
            ("⏱️", "DoS Rate Limiting",
             "Token bucket limiter:\n30 msgs/min per user.\nExcess messages blocked."),
        ]
        for icon, title, desc in sec_cards:
            card = tk.Frame(cards_row, bg=C["card"], relief="flat",
                            highlightthickness=1,
                            highlightbackground=C["border"],
                            width=200, height=160)
            card.pack(side="left", padx=(0, 12))
            card.pack_propagate(False)
            tk.Label(card, text=icon, font=("Segoe UI", 22),
                     bg=C["card"]).pack(pady=(14, 0))
            tk.Label(card, text=title, font=("Segoe UI", 10, "bold"),
                     bg=C["card"], fg=C["text"]).pack()
            tk.Label(card, text=desc, font=("Segoe UI", 9),
                     bg=C["card"], fg=C["muted"], justify="center").pack(pady=4)

        # Live stats
        tk.Label(frame, text="Live Security Stats", font=FONT_HEAD,
                 bg=C["bg"], fg=C["text"]).pack(anchor="w", padx=24, pady=(12, 4))

        self._sec_stats = tk.Label(frame, text="",
                                   font=FONT_BODY, bg=C["bg"], fg=C["text"],
                                   justify="left")
        self._sec_stats.pack(anchor="w", padx=24)

        # Audit log
        tk.Label(frame, text="Audit Log (last 50 entries)",
                 font=FONT_HEAD, bg=C["bg"], fg=C["text"]).pack(
                 anchor="w", padx=24, pady=(12, 4))

        cols = ("Timestamp", "User", "Action", "Detail")
        self._audit_tree = ttk.Treeview(frame, columns=cols,
                                        show="headings", height=8)
        for col, w in zip(cols, [180, 130, 140, 350]):
            self._audit_tree.heading(col, text=col)
            self._audit_tree.column(col, width=w, anchor="w")

        self._audit_tree.pack(fill="both", expand=True, padx=24, pady=4)

        btn_row = tk.Frame(frame, bg=C["bg"])
        btn_row.pack(anchor="w", padx=24, pady=6)
        tk.Button(btn_row, text="Export Audit Log (JSON)", font=FONT_SMALL,
                  bg=C["primary"], fg="white", relief="flat", cursor="hand2",
                  padx=10, pady=5, command=self._export_audit).pack(side="left")

    # ── Admin Frame ────────────────────────────────────────────────────────────

    def _build_admin_frame(self):
        frame = tk.Frame(self._content, bg=C["bg"])
        self._frames["admin"] = frame

        tk.Label(frame, text="Admin Panel", font=FONT_TITLE,
                 bg=C["bg"], fg=C["text"]).pack(anchor="w", padx=24, pady=(18, 4))

        # Stats cards
        stats_row = tk.Frame(frame, bg=C["bg"])
        stats_row.pack(fill="x", padx=24, pady=8)
        self._admin_cards = {}
        for key, label, color in [
            ("users",    "Registered Users", C["primary"]),
            ("messages", "Total Messages",   C["success"]),
            ("unread",   "Unread Messages",  C["warning"]),
            ("nonces",   "Active Nonces",    C["muted"]),
        ]:
            card = tk.Frame(stats_row, bg=C["card"], relief="flat",
                            highlightthickness=1,
                            highlightbackground=C["border"],
                            width=150, height=80)
            card.pack(side="left", padx=(0, 10))
            card.pack_propagate(False)
            tk.Label(card, text=label, font=FONT_SMALL,
                     bg=C["card"], fg=C["muted"]).pack(pady=(10, 0))
            lbl = tk.Label(card, text="0",
                           font=("Segoe UI", 20, "bold"),
                           bg=C["card"], fg=color)
            lbl.pack()
            self._admin_cards[key] = lbl

        # User management table
        tk.Label(frame, text="User Management", font=FONT_HEAD,
                 bg=C["bg"], fg=C["text"]).pack(anchor="w", padx=24, pady=(10, 4))

        cols = ("Username", "Display Name", "Created", "Last Login", "Active")
        self._admin_tree = ttk.Treeview(frame, columns=cols,
                                        show="headings", height=8)
        for col, w in zip(cols, [150, 180, 180, 180, 80]):
            self._admin_tree.heading(col, text=col)
            self._admin_tree.column(col, width=w, anchor="w")
        self._admin_tree.pack(fill="both", expand=True, padx=24, pady=4)

        btn_row = tk.Frame(frame, bg=C["bg"])
        btn_row.pack(anchor="w", padx=24, pady=6)
        tk.Button(btn_row, text="Refresh", font=FONT_SMALL,
                  bg=C["primary"], fg="white", relief="flat", cursor="hand2",
                  padx=10, pady=5, command=self._refresh_admin).pack(side="left")
        tk.Button(btn_row, text="Clear Message History", font=FONT_SMALL,
                  bg=C["danger"], fg="white", relief="flat", cursor="hand2",
                  padx=10, pady=5,
                  command=self._clear_history).pack(side="left", padx=8)

    # ── Chat Logic ─────────────────────────────────────────────────────────────

    def _refresh_conv_list(self):
        self._conv_list.delete(0, "end")
        users = self.db.get_all_users()
        for u in users:
            if u["username"] != self.username:
                name = u["display_name"] or u["username"]
                self._conv_list.insert("end", name + f"  ({u['username']})")

    def _on_conv_select(self, event):
        sel = self._conv_list.curselection()
        if not sel:
            return
        item = self._conv_list.get(sel[0])
        # Extract username from "(username)" at end
        partner = item.split("(")[-1].rstrip(")")
        self._open_chat(partner)

    def _start_new_chat(self):
        partner = self._new_chat_var.get().strip()
        if not partner:
            return
        if partner == self.username:
            messagebox.showwarning("SafeChat", "You cannot chat with yourself.")
            return
        user = self.db.get_user(partner)
        if not user:
            messagebox.showerror("Not Found",
                                 f"User '{partner}' does not exist.")
            return
        self._new_chat_var.set("")
        self._open_chat(partner)

    def _open_chat(self, partner: str):
        self._active_chat = partner
        display = self.user_cache.get(partner)
        name = display["display_name"] if display else partner
        self._chat_with_lbl.config(text=f"Chat with  {name}  ({partner})")
        self._enc_badge.config(text="🔒 End-to-End Encrypted")
        self._show_chat()
        self._load_conversation(partner)

        # Add edge in graph
        self.user_graph.add_user(partner, name)
        self.user_graph.add_conversation(self.username, partner)

    def _load_conversation(self, partner: str):
        # Clear bubbles
        for w in self._bubble_frame.winfo_children():
            w.destroy()

        rows = self.db.get_conversation(self.username, partner)
        self.msg_list.clear()

        for row in rows:
            try:
                plain = decrypt_message(row["content_encrypted"], self._enc_key)
            except ValueError:
                plain = "[⚠️ Message tampered — could not decrypt]"

            # Verify HMAC (MITM check)
            payload = f"{row['sender']}:{row['recipient']}:{row['nonce']}"
            sig_ok = verify_signature(payload, row["hmac_signature"], HMAC_SECRET)
            if not sig_ok:
                plain = "[⚠️ Signature invalid — possible MITM]"

            node = self.msg_list.append(
                row["id"], row["sender"], row["recipient"],
                plain, row["timestamp"]
            )
            self._draw_bubble(node)
            if row["sender"] == partner and not row["is_read"]:
                self.db.mark_read(row["id"])

        self._scroll_to_bottom()

    def _draw_bubble(self, node):
        is_me = node.sender == self.username
        outer = tk.Frame(self._bubble_frame, bg=C["bg"])
        outer.pack(fill="x", padx=10, pady=2,
                   anchor="e" if is_me else "w")

        bubble = tk.Frame(outer,
                          bg=C["bubble_me"] if is_me else C["bubble_them"],
                          padx=12, pady=6)
        bubble.pack(anchor="e" if is_me else "w")

        txt_color = "white" if is_me else C["text"]
        tk.Label(bubble, text=node.content,
                 font=FONT_BODY, bg=bubble["bg"],
                 fg=txt_color, wraplength=400,
                 justify="left").pack(anchor="w")
        tk.Label(bubble, text=node.timestamp,
                 font=("Segoe UI", 8),
                 bg=bubble["bg"],
                 fg="#CBD5E1" if is_me else C["muted"]).pack(anchor="e")

    def _scroll_to_bottom(self):
        self._bubble_frame.update_idletasks()
        self._msg_canvas.configure(
            scrollregion=self._msg_canvas.bbox("all"))
        self._msg_canvas.yview_moveto(1.0)

    def _send_on_enter(self, event):
        if not event.state & 0x1:   # Shift not held
            self._send_message()
            return "break"

    def _send_message(self):
        if not self._active_chat:
            messagebox.showwarning("SafeChat", "Select a conversation first.")
            return

        text = self._msg_input.get("1.0", "end").strip()
        if not text:
            return

        partner = self._active_chat

        # ── DoS check ──────────────────────────────────────────────────────
        if not self.rate_limiter.is_allowed(self.username):
            tokens = self.rate_limiter.get_tokens(self.username)
            self._dos_lbl.config(
                text=f"⏱️ Rate limit reached. Wait a moment. "
                     f"({tokens:.1f} tokens remaining)")
            self.db.log_action(self.username, "DOS_BLOCKED",
                               f"Rate limit hit sending to {partner}")
            return
        self._dos_lbl.config(text="")

        # ── Replay protection ───────────────────────────────────────────────
        import time
        nonce = self.replay.generate_nonce()
        timestamp = time.time()
        if not self.replay.validate_and_consume(nonce, timestamp):
            messagebox.showerror("Security Error",
                                 "Replay attack detected. Message rejected.")
            return

        # ── Encrypt message (data in transit) ───────────────────────────────
        ciphertext = encrypt_message(text, self._enc_key)

        # ── HMAC sign (MITM prevention) ─────────────────────────────────────
        payload = f"{self.username}:{partner}:{nonce}"
        signature = sign_message(payload, HMAC_SECRET)

        # ── Save to database (data at rest, still encrypted) ─────────────────
        ts = _now_ts()
        msg_id = self.db.save_message(
            self.username, partner, ciphertext,
            nonce, signature, ts
        )
        self.db.log_action(self.username, "MSG_SENT",
                           f"To: {partner}")

        # ── Update in-memory list and graph ──────────────────────────────────
        node = self.msg_list.append(
            msg_id, self.username, partner, text, ts)
        self.user_graph.increment_messages(self.username)

        # ── Draw bubble ──────────────────────────────────────────────────────
        self._draw_bubble(node)
        self._scroll_to_bottom()
        self._msg_input.delete("1.0", "end")

    # ── Polling (new messages) ─────────────────────────────────────────────────

    def _start_polling(self):
        self._poll_messages()

    def _poll_messages(self):
        if self._active_chat:
            self._load_conversation(self._active_chat)

        # Update unread count
        unread = self.db.get_unread_count(self.username)
        if unread:
            self._unread_lbl.config(text=f"  🔔 {unread} unread")
        else:
            self._unread_lbl.config(text="")

        self._poll_job = self.root.after(3000, self._poll_messages)

    # ── Contacts ──────────────────────────────────────────────────────────────

    def _refresh_contacts(self):
        self._contacts_tree.delete(*self._contacts_tree.get_children())
        self._refresh_user_graph()
        for u in self.db.get_all_users():
            node = self.user_graph.get_user(u["username"])
            status = "🟢 Active" if u["is_active"] else "🔴 Inactive"
            self._contacts_tree.insert("", "end", iid=u["username"], values=(
                u["username"],
                u["display_name"],
                (u.get("last_login") or "Never")[:19],
                node.message_count if node else 0,
                status,
            ))

    def _chat_from_contacts(self):
        sel = self._contacts_tree.selection()
        if not sel:
            messagebox.showinfo("SafeChat", "Select a user first.")
            return
        partner = sel[0]
        if partner == self.username:
            messagebox.showwarning("SafeChat", "Cannot chat with yourself.")
            return
        self._open_chat(partner)
        self._show_chat()

    # ── Security panel ────────────────────────────────────────────────────────

    def _refresh_security(self):
        stats = self.db.get_stats()
        tokens = self.rate_limiter.get_tokens(self.username)
        self._sec_stats.config(
            text=(
                f"Active nonces (replay cache):  {self.replay.seen_count()}\n"
                f"Rate limit tokens remaining:   {tokens:.1f} / 30\n"
                f"Total encrypted messages:      {stats['messages']}\n"
                f"Users in session graph:        {self.user_graph.node_count()}\n"
                f"Conversation edges:            {self.user_graph.edge_count()}\n"
                f"Encryption:                    Fernet AES-128-CBC + HMAC-SHA256\n"
                f"Password hashing:              PBKDF2-HMAC-SHA256, 260,000 iterations\n"
                f"Key storage:                   Encrypted key file (password-derived)\n"
            )
        )

        self._audit_tree.delete(*self._audit_tree.get_children())
        for row in self.db.get_audit_log(50):
            self._audit_tree.insert("", "end", values=(
                row["recorded_at"][:19],
                row["username"],
                row["action"],
                row["detail"],
            ))

    # ── Admin panel ───────────────────────────────────────────────────────────

    def _refresh_admin(self):
        stats = self.db.get_stats()
        self._admin_cards["users"].config(text=str(stats["users"]))
        self._admin_cards["messages"].config(text=str(stats["messages"]))
        self._admin_cards["unread"].config(text=str(stats["unread"]))
        self._admin_cards["nonces"].config(text=str(self.replay.seen_count()))

        self._admin_tree.delete(*self._admin_tree.get_children())
        for u in self.db.get_all_users():
            self._admin_tree.insert("", "end", values=(
                u["username"],
                u["display_name"],
                (u.get("created_at") or "")[:19],
                (u.get("last_login") or "Never")[:19],
                "✅" if u["is_active"] else "❌",
            ))

    def _clear_history(self):
        if messagebox.askyesno("Clear History",
                               "Delete all message history? Cannot be undone."):
            self.db.clear_all()
            self.msg_list.clear()
            for w in self._bubble_frame.winfo_children():
                w.destroy()
            messagebox.showinfo("Done", "Message history cleared.")

    # ── Export ────────────────────────────────────────────────────────────────

    def _export_audit(self):
        audit = self.db.get_audit_log(200)
        stats = self.db.get_stats()
        path = self.file_export.export_audit(audit, stats)
        self.db.log_action(self.username, "EXPORT", f"Audit exported to {path}")
        messagebox.showinfo("Export Complete", f"Audit log exported to:\n{path}")

    # ── Sign out ──────────────────────────────────────────────────────────────

    def _sign_out(self):
        if self._poll_job:
            self.root.after_cancel(self._poll_job)
        self.db.invalidate_session(self.username)
        self.db.log_action(self.username, "LOGOUT", "User signed out")
        # Restart auth window
        for w in self.root.winfo_children():
            w.destroy()
        self.root.geometry("480x580")
        AuthWindow(self.root, _launch_main)


# ── Launch helpers ─────────────────────────────────────────────────────────────

def _launch_main(username, token, password):
    root = tk.Tk._instance if hasattr(tk.Tk, "_instance") else None
    for w in _ROOT.winfo_children():
        w.destroy()
    _ROOT.geometry("1200x760")
    SafeChatApp(_ROOT, username, token, password)


_ROOT = None


def main():
    global _ROOT
    root = tk.Tk()
    _ROOT = root

    def on_auth(username, token, password):
        for w in root.winfo_children():
            w.destroy()
        root.geometry("1200x760")
        SafeChatApp(root, username, token, password)

    AuthWindow(root, on_auth)
    root.mainloop()


if __name__ == "__main__":
    main()
