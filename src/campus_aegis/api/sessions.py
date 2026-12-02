"""Local users and revocable browser sessions backed by the configured business DB."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
import threading
import time
from pathlib import Path

from campus_aegis.core.config import load_settings
from campus_aegis.core.errors import QuotaExceededError, ValidationError
from campus_aegis.platform.database import connect, migrate

MIGRATIONS = [[
    "CREATE TABLE IF NOT EXISTS auth_users(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL,disabled INTEGER NOT NULL DEFAULT 0,failures INTEGER NOT NULL DEFAULT 0,locked_until REAL NOT NULL DEFAULT 0)",
    "CREATE TABLE IF NOT EXISTS auth_sessions(token_hash TEXT PRIMARY KEY,username TEXT NOT NULL,expires REAL NOT NULL)",
    "CREATE INDEX IF NOT EXISTS auth_sessions_user ON auth_sessions(username)",
], [
    "CREATE TABLE IF NOT EXISTS auth_oidc_sessions(token_hash TEXT PRIMARY KEY,principal TEXT NOT NULL,role TEXT NOT NULL,expires REAL NOT NULL)",
]]


_password_slots = threading.BoundedSemaphore(2)


def password_hash(password, salt):
    if not _password_slots.acquire(blocking=False):
        raise QuotaExceededError("Password verification busy; retry shortly")
    try:
        return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=131072, r=8, p=1, maxmem=268435456).hex()
    finally:
        _password_slots.release()


def csrf(token):
    return hmac.new(token.encode(), b"campus-aegis-csrf", hashlib.sha256).hexdigest()


class SessionStore:
    def __init__(self, settings):
        self.settings = settings
        configured = settings.storage.business_database_url
        path = Path(settings.api.session_database_path).expanduser()
        self.target = configured.get_secret_value() if configured else (path if path.is_absolute() else settings.config_dir.parent / path)
        migrate(self.target, "auth", MIGRATIONS)

    def create_user(self, username, password, role):
        if not username.strip() or len(username)>128 or len(password)<12 or len(password)>1024 or not role.isascii() or not role.replace('_','').isalpha():
            raise ValidationError("Invalid username/role or password shorter than 12 characters")
        salt = secrets.token_hex(16)
        encoded = password_hash(password, salt)
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT username FROM auth_users WHERE username=?", (username,)).fetchone():
                raise ValidationError("User already exists")
            db.execute("INSERT INTO auth_users(username,salt,password_hash,role) VALUES (?,?,?,?)", (username,salt,encoded,role))

    def login(self, username, password):
        if len(password)>1024 or len(username)>128:
            return None
        with connect(self.target) as db:
            row = db.execute("SELECT * FROM auth_users WHERE username=?", (username,)).fetchone()
        # Perform equivalent password work for unknown identities; never store plaintext.
        encoded = password_hash(password, row['salt'] if row else secrets.token_hex(16))
        now = time.time()
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT * FROM auth_users WHERE username=?", (username,)).fetchone()
            if not current:
                return None
            valid = row and current['password_hash']==row['password_hash'] and hmac.compare_digest(encoded,current['password_hash'])
            if current['disabled'] or current['locked_until']>now:
                return None
            if not valid:
                attempts=current['failures']+1
                db.execute("UPDATE auth_users SET failures=?,locked_until=? WHERE username=?", (attempts,now+300 if attempts>=5 else 0,username))
                return None
            db.execute("UPDATE auth_users SET failures=0,locked_until=0 WHERE username=?", (username,))
            token=secrets.token_urlsafe(32)
            db.execute("INSERT INTO auth_sessions VALUES (?,?,?)", (hashlib.sha256(token.encode()).hexdigest(),username,now+self.settings.api.session_ttl_s))
            db.execute("DELETE FROM auth_sessions WHERE expires<=?", (now,))
        return token

    def resolve(self, token):
        if not token or len(token)>256:
            return None
        with connect(self.target) as db:
            row=db.execute("SELECT u.username,u.role,s.expires FROM auth_sessions s JOIN auth_users u ON s.username=u.username WHERE s.token_hash=? AND s.expires>? AND u.disabled=0", (hashlib.sha256(token.encode()).hexdigest(),time.time())).fetchone()
            if not row:
                row = db.execute("SELECT principal,role,expires FROM auth_oidc_sessions WHERE token_hash=? AND expires>?",
                                 (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()
        return {"username":row[0],"role":row[1],"expires":row[2],"csrf":csrf(token)} if row else None

    def create_oidc_session(self, principal: str, role: str, token_expiry: int) -> str:
        token = secrets.token_urlsafe(32)
        now = time.time()
        expires = min(now + self.settings.api.session_ttl_s, token_expiry)
        if expires <= now:
            raise ValidationError("OIDC access token expired")
        with connect(self.target) as db:
            db.execute("DELETE FROM auth_oidc_sessions WHERE expires<=?", (now,))
            db.execute("INSERT INTO auth_oidc_sessions VALUES (?,?,?,?)",
                       (hashlib.sha256(token.encode()).hexdigest(), principal, role, expires))
        return token

    def revoke(self, token):
        with connect(self.target) as db:
            db.execute("DELETE FROM auth_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
            db.execute("DELETE FROM auth_oidc_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))

    def disable(self, username):
        with connect(self.target) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE auth_users SET disabled=1 WHERE username=?", (username,))
            db.execute("DELETE FROM auth_sessions WHERE username=?", (username,))


def main():
    import getpass
    parser=argparse.ArgumentParser(description="Provision a local user; no default accounts")
    parser.add_argument("action",choices=["create","disable"])
    parser.add_argument("--username",required=True)
    parser.add_argument("--role")
    args=parser.parse_args()
    store=SessionStore(load_settings())
    if args.action=="create":
        if not args.role:
            parser.error("--role is required")
        password=getpass.getpass("Password: ")
        if password!=getpass.getpass("Confirm password: "):
            parser.error("Passwords do not match")
        store.create_user(args.username,password,args.role)
    else:
        store.disable(args.username)
    print("User operation completed")


if __name__=="__main__":
    main()
