import os
import json
import time
import sqlite3
import hashlib
import hmac
import secrets
import re
import struct
import base64
from pathlib import Path
from typing import Optional
from contextlib import contextmanager
from fastapi import FastAPI, Request, Response, HTTPException, Depends
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = BASE_DIR / "public"
DATA_DIR = Path(os.environ.get("AVELIS_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
SQLITE_PATH = DATA_DIR / "avelis.db"

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_NEON = bool(DATABASE_URL and DATABASE_URL.startswith(("postgres://", "postgresql://")) and psycopg is not None)

PUBLIC_BRANDS = ["avezqi", "mevqi", "naeqo", "veqzi", "sharim"]
ALL_WORKSPACE_PLATFORMS = ["avezqi", "mevqi", "naeqo", "veqzi", "sharim"]  # ezqir excluded for normal accounts

OWNER_EMAIL = os.environ.get("AVELIS_OWNER_EMAIL", "").strip().lower()
OWNER_TOTP_SECRET = os.environ.get("AVELIS_OWNER_TOTP_SECRET", "").strip()
SESSION_SECRET = os.environ.get("AVELIS_SESSION_SECRET", secrets.token_hex(32))

app = FastAPI(title="Avelis Platform", docs_url=None, redoc_url=None, openapi_url=None)


class DBAdapter:
    """Unified parameterized DB adapter supporting Neon PostgreSQL (via DATABASE_URL) and SQLite fallback."""
    def __init__(self, conn, is_postgres: bool):
        self.conn = conn
        self.is_postgres = is_postgres

    def _adapt_sql(self, sql: str) -> str:
        if not self.is_postgres:
            return sql
        # Convert SQLite ? placeholders to Postgres %s placeholders
        return sql.replace("?", "%s")

    def execute(self, sql: str, params: tuple = ()):
        cur = self.conn.cursor()
        cur.execute(self._adapt_sql(sql), params)
        return cur

    def executescript(self, script: str):
        cur = self.conn.cursor()
        for stmt in script.split(";"):
            s = stmt.strip()
            if s:
                cur.execute(s)
        return cur


@contextmanager
def db():
    if USE_NEON:
        conn = psycopg.connect(DATABASE_URL, row_factory=dict_row)
        try:
            yield DBAdapter(conn, True)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        conn = sqlite3.connect(str(SQLITE_PATH), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield DBAdapter(conn, False)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def email(addr: str) -> str:
    return (addr or "").strip().lower()


def digest(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
    return f"scrypt${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        parts = stored.split("$")
        if len(parts) != 3 or parts[0] != "scrypt":
            return False
        _, salt, expected_hex = parts
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def verify_totp_6digit(code: str) -> bool:
    cleaned = re.sub(r"\s+", "", code or "")
    if not re.fullmatch(r"\d{6}", cleaned) or not OWNER_TOTP_SECRET:
        return False
    try:
        key = base64.b32decode(OWNER_TOTP_SECRET.upper() + "=" * ((8 - len(OWNER_TOTP_SECRET) % 8) % 8))
    except Exception:
        key = OWNER_TOTP_SECRET.encode("utf-8")
    now_step = int(time.time()) // 30
    for delta in (-1, 0, 1):
        msg = struct.pack(">Q", now_step + delta)
        h = hmac.new(key, msg, hashlib.sha1).digest()
        o = h[-1] & 0x0F
        otp = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000
        if hmac.compare_digest(f"{otp:06d}", cleaned):
            return True
    return False


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS organizations (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            allowed_platforms TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            org_id TEXT NOT NULL REFERENCES organizations(id),
            role TEXT NOT NULL DEFAULT 'member',
            password_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            is_founder INTEGER NOT NULL DEFAULT 0,
            expires_at BIGINT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS invites (
            code_hash TEXT PRIMARY KEY,
            org_id TEXT,
            invited_email TEXT NOT NULL,
            expires_at BIGINT NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS access_requests (
            id TEXT PRIMARY KEY,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL,
            organization TEXT NOT NULL,
            product TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rate_limits (
            key TEXT PRIMARY KEY,
            attempts INTEGER NOT NULL,
            window_start BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS activity_logs (
            id TEXT PRIMARY KEY,
            actor_email TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            alert_level TEXT NOT NULL DEFAULT 'info',
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS avezqi_items (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            capability TEXT NOT NULL,
            title TEXT NOT NULL,
            stage TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            updated_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_channels (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            name TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_messages (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_contacts (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            org_name TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_tasks (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_docs (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            updated_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mevqi_invoices (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            client_name TEXT NOT NULL,
            amount_cad DOUBLE PRECISION NOT NULL,
            status TEXT NOT NULL DEFAULT 'draft',
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS naeqo_plans (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            label TEXT NOT NULL,
            monthly_cad DOUBLE PRECISION NOT NULL,
            data_gb INTEGER NOT NULL,
            is_estimate INTEGER NOT NULL DEFAULT 1,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS naeqo_phones (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            model TEXT NOT NULL,
            manufacturer TEXT NOT NULL,
            status_note TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS naeqo_enquiries (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            topic TEXT NOT NULL,
            tracking_code TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS veqzi_invites (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            invitee_email TEXT NOT NULL,
            code_preview TEXT NOT NULL,
            single_use INTEGER NOT NULL DEFAULT 1,
            used INTEGER NOT NULL DEFAULT 0,
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS veqzi_agents (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            name TEXT NOT NULL,
            scope TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_at BIGINT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sharim_card (
            org_id TEXT PRIMARY KEY,
            essentials_enabled INTEGER NOT NULL DEFAULT 1,
            essentials_budget DOUBLE PRECISION NOT NULL DEFAULT 500.0,
            ritual_enabled INTEGER NOT NULL DEFAULT 1,
            ritual_budget DOUBLE PRECISION NOT NULL DEFAULT 300.0,
            curated_enabled INTEGER NOT NULL DEFAULT 1,
            curated_budget DOUBLE PRECISION NOT NULL DEFAULT 1000.0,
            founder_enabled INTEGER NOT NULL DEFAULT 0,
            founder_budget DOUBLE PRECISION NOT NULL DEFAULT 2500.0,
            updated_at BIGINT NOT NULL
        );
        """)
        now = int(time.time())
        c.execute(
            "INSERT INTO organizations (id, name, allowed_platforms, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
            ("org-default", "Ditheka Sandbox Org", json.dumps(ALL_WORKSPACE_PLATFORMS), now),
        )
        test_email = email(os.environ.get("AVELIS_TEST_EMAIL", ""))
        test_pass = os.environ.get("AVELIS_TEST_PASSWORD", "")
        if test_email and len(test_pass) >= 12:
            c.execute(
                "INSERT INTO users (id, email, full_name, org_id, role, password_hash, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'active', ?) ON CONFLICT (id) DO NOTHING",
                ("usr-test", test_email, "Test Member", "org-default", "owner", hash_password(test_pass), now),
            )
        if OWNER_EMAIL:
            c.execute(
                "INSERT INTO organizations (id, name, allowed_platforms, created_at) VALUES (?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
                ("org-founder", "Founder Control", json.dumps(ALL_WORKSPACE_PLATFORMS + ["ezqir"]), now),
            )


def configure_operator(owner_email_val: str):
    global OWNER_EMAIL
    OWNER_EMAIL = email(owner_email_val)
    init_db()


def log_activity(actor: str, action: str, detail: str, alert_level: str = "info"):
    with db() as c:
        c.execute(
            "INSERT INTO activity_logs (id, actor_email, action, detail, alert_level, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (f"act-{secrets.token_hex(6)}", actor, action, detail, alert_level, int(time.time())),
        )


def check_rate_limit(key: str, max_attempts: int = 8, window_sec: int = 60):
    now = int(time.time())
    with db() as c:
        row = c.execute("SELECT attempts, window_start FROM rate_limits WHERE key = ?", (key,)).fetchone()
        if not row or now - row["window_start"] >= window_sec:
            c.execute(
                "INSERT INTO rate_limits (key, attempts, window_start) VALUES (?, 1, ?) "
                "ON CONFLICT (key) DO UPDATE SET attempts = 1, window_start = EXCLUDED.window_start",
                (key, now),
            )
            return
        if row["attempts"] >= max_attempts:
            raise HTTPException(status_code=429, detail="Too many sign-in attempts. Please wait and try again.")
        c.execute("UPDATE rate_limits SET attempts = attempts + 1 WHERE key = ?", (key,))


def get_current_user(request: Request):
    token = request.cookies.get("avelis_session", "")
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    now = int(time.time())
    with db() as c:
        sess = c.execute(
            "SELECT user_id, is_founder, expires_at FROM sessions WHERE token_hash = ?",
            (digest(token),),
        ).fetchone()
        if not sess or sess["expires_at"] < now:
            raise HTTPException(status_code=401, detail="Session expired or invalid.")
        user = c.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
        if not user:
            raise HTTPException(status_code=401, detail="User not found.")
        if user["status"] == "suspended":
            raise HTTPException(status_code=403, detail="Account is suspended.")
        return dict(user)


def require_founder(request: Request):
    user = get_current_user(request)
    token = request.cookies.get("avelis_session", "")
    with db() as c:
        sess = c.execute("SELECT is_founder FROM sessions WHERE token_hash = ?", (digest(token),)).fetchone()
    if not sess or not sess["is_founder"] or (OWNER_EMAIL and email(user["email"]) != OWNER_EMAIL):
        raise HTTPException(status_code=403, detail="Founder privileges required.")
    return user


def org_allowed_platforms(org_id: str) -> list[str]:
    with db() as c:
        org = c.execute("SELECT allowed_platforms FROM organizations WHERE id = ?", (org_id,)).fetchone()
    if not org:
        return []
    platforms = json.loads(org["allowed_platforms"])
    return [p for p in platforms if p in ALL_WORKSPACE_PLATFORMS]


def enforce_platform_access(user: dict, platform: str):
    if platform == "ezqir":
        raise HTTPException(status_code=403, detail="Ëzqir is restricted and not available in standard workspace.")
    allowed = org_allowed_platforms(user["org_id"])
    if platform not in allowed:
        raise HTTPException(status_code=403, detail=f"Platform '{platform}' is not enabled for your organization.")


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    blocked_exact = {"/server.py", "/.env", "/requirements.txt", "/openapi.json", "/docs"}
    p = request.url.path
    if p in blocked_exact or p.startswith("/tests"):
        return Response(content="Not Found", status_code=404, media_type="text/plain")

    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    for h in list(response.headers.keys()):
        if h.lower().startswith("access-control-allow-"):
            del response.headers[h]
    return response


@app.on_event("startup")
def on_startup():
    init_db()


@app.get("/api/status")
def api_status():
    return {
        "status": "ok",
        "database": "neon_postgres" if USE_NEON else "sqlite_local",
        "environment": "sandbox",
        "public_brands": PUBLIC_BRANDS,
        "workspace_platforms": ALL_WORKSPACE_PLATFORMS,
    }


class SignUpPayload(BaseModel):
    full_name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=180)
    company: str = Field(..., min_length=1, max_length=160)
    password: str = Field(..., min_length=12, max_length=256)
    invite_code: Optional[str] = None


@app.post("/api/auth/signup")
def api_signup(payload: SignUpPayload, response: Response):
    if len(payload.password) < 12:
        raise HTTPException(status_code=400, detail="Password must be at least 12 characters long.")
    user_email = email(payload.email)
    if "@" not in user_email or "." not in user_email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    now = int(time.time())
    org_id = f"org-{secrets.token_hex(6)}"
    with db() as c:
        existing = c.execute("SELECT id FROM users WHERE email = ?", (user_email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with that email already exists.")

        if payload.invite_code and payload.invite_code.strip():
            code_hash = digest(payload.invite_code.strip())
            inv = c.execute("SELECT * FROM invites WHERE code_hash = ?", (code_hash,)).fetchone()
            if not inv:
                raise HTTPException(status_code=400, detail="Invalid invitation code.")
            if inv["revoked"]:
                raise HTTPException(status_code=400, detail="This invitation code has been revoked.")
            if inv["used"]:
                raise HTTPException(status_code=400, detail="This invitation code has already been used.")
            if inv["expires_at"] < now:
                raise HTTPException(status_code=400, detail="This invitation code has expired.")
            if email(inv["invited_email"]) != user_email:
                raise HTTPException(status_code=400, detail="This invitation code is tied to a different email address.")
            c.execute("UPDATE invites SET used = 1 WHERE code_hash = ?", (code_hash,))
            org_id = inv["org_id"] or org_id
        else:
            c.execute(
                "INSERT INTO organizations (id, name, allowed_platforms, created_at) VALUES (?, ?, ?, ?)",
                (org_id, payload.company.strip(), json.dumps(ALL_WORKSPACE_PLATFORMS), now),
            )

        uid = f"usr-{secrets.token_hex(6)}"
        c.execute(
            "INSERT INTO users (id, email, full_name, org_id, role, password_hash, status, created_at) VALUES (?, ?, ?, ?, 'owner', ?, 'active', ?)",
            (uid, user_email, payload.full_name.strip(), org_id, hash_password(payload.password), now),
        )
        token = secrets.token_urlsafe(32)
        c.execute(
            "INSERT INTO sessions (token_hash, user_id, is_founder, expires_at, created_at) VALUES (?, ?, 0, ?, ?)",
            (digest(token), uid, now + 86400 * 7, now),
        )

    log_activity(user_email, "signup", f"Created account in org {org_id}", "info")
    response.set_cookie(key="avelis_session", value=token, httponly=True, samesite="lax", path="/")
    return {"ok": True, "redirect": "/workspace/", "email": user_email}


class SignInPayload(BaseModel):
    email: str
    password: str


@app.post("/api/auth/signin")
def api_signin(payload: SignInPayload, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    user_email = email(payload.email)
    check_rate_limit(f"signin:{client_ip}:{user_email}")

    if not user_email or not payload.password:
        raise HTTPException(status_code=400, detail="Email and password are required.")

    with db() as c:
        user = c.execute("SELECT * FROM users WHERE email = ?", (user_email,)).fetchone()
        if not user or not verify_password(payload.password, user["password_hash"]):
            log_activity(user_email or "unknown", "signin_failed", "Invalid credentials", "warning")
            raise HTTPException(status_code=401, detail="Invalid email or password.")
        if user["status"] == "suspended":
            raise HTTPException(status_code=403, detail="This account is suspended.")
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        c.execute(
            "INSERT INTO sessions (token_hash, user_id, is_founder, expires_at, created_at) VALUES (?, ?, 0, ?, ?)",
            (digest(token), user["id"], now + 86400 * 7, now),
        )

    log_activity(user_email, "signin", "Signed in to workspace", "info")
    response.set_cookie(key="avelis_session", value=token, httponly=True, samesite="lax", path="/")
    return {"ok": True, "redirect": "/workspace/", "email": user_email}


class AccessRequestPayload(BaseModel):
    full_name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=180)
    organization: str = Field(..., min_length=1, max_length=160)
    product: str = Field(..., min_length=1, max_length=80)


@app.post("/api/access-requests")
def api_access_request(payload: AccessRequestPayload):
    req_id = f"req-{secrets.token_hex(6)}"
    now = int(time.time())
    with db() as c:
        c.execute(
            "INSERT INTO access_requests (id, full_name, email, organization, product, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
            (req_id, payload.full_name.strip(), email(payload.email), payload.organization.strip(), payload.product.strip(), now),
        )
    log_activity(email(payload.email), "access_request", f"Requested access for {payload.product}", "info")
    return {
        "ok": True,
        "id": req_id,
        "email_sent": False,
        "message": "Access request recorded. Outbound email delivery is not enabled in this environment; a founder administrator can review your request.",
    }


@app.get("/api/workspace")
def api_workspace(user: dict = Depends(get_current_user)):
    allowed = org_allowed_platforms(user["org_id"])
    return {
        "user": {"email": user["email"], "full_name": user["full_name"], "org_id": user["org_id"]},
        "platforms": allowed,
        "hidden_platforms": ["ezqir"],
    }


# --- Avëzqi ---
class AvezqiItemPayload(BaseModel):
    capability: str
    title: str = Field(..., min_length=1, max_length=200)
    stage: str
    details: str = ""


@app.get("/api/avezqi/items")
def avezqi_list(user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "avezqi")
    with db() as c:
        rows = c.execute(
            "SELECT * FROM avezqi_items WHERE org_id = ? ORDER BY updated_at DESC",
            (user["org_id"],),
        ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/avezqi/items")
def avezqi_create(payload: AvezqiItemPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "avezqi")
    valid_caps = {
        "advisor", "forge", "guardian", "digital-twin",
        "autorepair", "trust-passport", "opportunity-intelligence",
    }
    valid_stages = {"Discover", "Understand", "Govern", "Simulate", "Approve", "Execute", "Verify"}
    if payload.capability not in valid_caps:
        raise HTTPException(status_code=400, detail="Unknown Avëzqi capability.")
    if payload.stage not in valid_stages:
        raise HTTPException(status_code=400, detail="Invalid workflow stage.")
    item_id = f"avz-{secrets.token_hex(6)}"
    now = int(time.time())
    with db() as c:
        c.execute(
            "INSERT INTO avezqi_items (id, org_id, capability, title, stage, payload_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (item_id, user["org_id"], payload.capability, payload.title.strip(), payload.stage, json.dumps({"details": payload.details}), now),
        )
    return {"id": item_id, "capability": payload.capability, "title": payload.title.strip(), "stage": payload.stage}


# --- Mëvqi ---
class MevqiChannelPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)


class MevqiMessagePayload(BaseModel):
    channel_id: str
    body: str = Field(..., min_length=1, max_length=1000)


class MevqiContactPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=180)
    org_name: str = ""


class MevqiTaskPayload(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    status: str = "todo"


class MevqiTaskStatusPayload(BaseModel):
    status: str


class MevqiDocPayload(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    content: str = ""


class MevqiInvoicePayload(BaseModel):
    client_name: str = Field(..., min_length=1, max_length=160)
    amount_cad: float = Field(..., gt=0)


@app.get("/api/mevqi/state")
def mevqi_state(user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    with db() as c:
        channels = [dict(r) for r in c.execute("SELECT * FROM mevqi_channels WHERE org_id = ?", (user["org_id"],)).fetchall()]
        messages = [dict(r) for r in c.execute("SELECT * FROM mevqi_messages WHERE org_id = ?", (user["org_id"],)).fetchall()]
        contacts = [dict(r) for r in c.execute("SELECT * FROM mevqi_contacts WHERE org_id = ?", (user["org_id"],)).fetchall()]
        tasks = [dict(r) for r in c.execute("SELECT * FROM mevqi_tasks WHERE org_id = ?", (user["org_id"],)).fetchall()]
        docs = [dict(r) for r in c.execute("SELECT * FROM mevqi_docs WHERE org_id = ?", (user["org_id"],)).fetchall()]
        invoices = [dict(r) for r in c.execute("SELECT * FROM mevqi_invoices WHERE org_id = ?", (user["org_id"],)).fetchall()]
    return {"channels": channels, "messages": messages, "contacts": contacts, "tasks": tasks, "docs": docs, "invoices": invoices}


@app.post("/api/mevqi/channels")
def mevqi_create_channel(payload: MevqiChannelPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    cid = f"ch-{secrets.token_hex(5)}"
    with db() as c:
        c.execute("INSERT INTO mevqi_channels (id, org_id, name, created_at) VALUES (?, ?, ?, ?)", (cid, user["org_id"], payload.name.strip(), int(time.time())))
    return {"id": cid, "name": payload.name.strip()}


@app.post("/api/mevqi/messages")
def mevqi_post_message(payload: MevqiMessagePayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    mid = f"msg-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO mevqi_messages (id, org_id, channel_id, author, body, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (mid, user["org_id"], payload.channel_id, user["email"], payload.body.strip(), int(time.time())),
        )
    return {"id": mid}


@app.post("/api/mevqi/contacts")
def mevqi_add_contact(payload: MevqiContactPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    ctid = f"ct-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO mevqi_contacts (id, org_id, name, email, org_name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (ctid, user["org_id"], payload.name.strip(), email(payload.email), payload.org_name.strip(), int(time.time())),
        )
    return {"id": ctid}


@app.post("/api/mevqi/tasks")
def mevqi_add_task(payload: MevqiTaskPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    tid = f"tsk-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO mevqi_tasks (id, org_id, title, status, created_at) VALUES (?, ?, ?, ?, ?)",
            (tid, user["org_id"], payload.title.strip(), payload.status.strip(), int(time.time())),
        )
    return {"id": tid}


@app.patch("/api/mevqi/tasks/{task_id}")
def mevqi_update_task(task_id: str, payload: MevqiTaskStatusPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    with db() as c:
        cur = c.execute("UPDATE mevqi_tasks SET status = ? WHERE id = ? AND org_id = ?", (payload.status.strip(), task_id, user["org_id"]))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Task not found.")
    return {"ok": True, "id": task_id, "status": payload.status.strip()}


@app.post("/api/mevqi/docs")
def mevqi_save_doc(payload: MevqiDocPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    did = f"doc-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO mevqi_docs (id, org_id, title, content, updated_at) VALUES (?, ?, ?, ?, ?)",
            (did, user["org_id"], payload.title.strip(), payload.content, int(time.time())),
        )
    return {"id": did}


@app.post("/api/mevqi/invoices")
def mevqi_draft_invoice(payload: MevqiInvoicePayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "mevqi")
    iid = f"inv-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO mevqi_invoices (id, org_id, client_name, amount_cad, status, created_at) VALUES (?, ?, ?, ?, 'draft', ?)",
            (iid, user["org_id"], payload.client_name.strip(), payload.amount_cad, int(time.time())),
        )
    return {"id": iid, "status": "draft"}


# --- Naëqo ---
class NaeqoPlanPayload(BaseModel):
    label: str = Field(..., min_length=1, max_length=120)
    monthly_cad: float = Field(..., ge=25.0, le=150.0)
    data_gb: int = Field(..., ge=1, le=500)


class NaeqoPhonePayload(BaseModel):
    model: str = Field(..., min_length=1, max_length=120)
    manufacturer: str = Field(..., min_length=1, max_length=80)
    status_note: str = "Prospective / Sandbox listing"


class NaeqoEnquiryPayload(BaseModel):
    topic: str = Field(..., min_length=1, max_length=200)


@app.get("/api/naeqo/state")
def naeqo_state(user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "naeqo")
    with db() as c:
        plans = [dict(r) for r in c.execute("SELECT * FROM naeqo_plans WHERE org_id = ?", (user["org_id"],)).fetchall()]
        phones = [dict(r) for r in c.execute("SELECT * FROM naeqo_phones WHERE org_id = ?", (user["org_id"],)).fetchall()]
        enquiries = [dict(r) for r in c.execute("SELECT * FROM naeqo_enquiries WHERE org_id = ?", (user["org_id"],)).fetchall()]
    return {"estimate_only": True, "currency": "CAD", "range": [25, 150], "plans": plans, "phones": phones, "enquiries": enquiries}


@app.post("/api/naeqo/plans")
def naeqo_save_plan(payload: NaeqoPlanPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "naeqo")
    if not (25.0 <= payload.monthly_cad <= 150.0):
        raise HTTPException(status_code=400, detail="Plan estimate must be between $25 and $150 CAD.")
    pid = f"pln-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO naeqo_plans (id, org_id, label, monthly_cad, data_gb, is_estimate, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (pid, user["org_id"], payload.label.strip(), payload.monthly_cad, payload.data_gb, int(time.time())),
        )
    return {"id": pid, "estimate_only": True}


@app.post("/api/naeqo/phones")
def naeqo_save_phone(payload: NaeqoPhonePayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "naeqo")
    phid = f"phn-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO naeqo_phones (id, org_id, model, manufacturer, status_note, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (phid, user["org_id"], payload.model.strip(), payload.manufacturer.strip(), payload.status_note.strip(), int(time.time())),
        )
    return {"id": phid}


@app.post("/api/naeqo/enquiries")
def naeqo_create_enquiry(payload: NaeqoEnquiryPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "naeqo")
    eid = f"enq-{secrets.token_hex(5)}"
    tracking = f"TRK-{secrets.token_hex(4).upper()}"
    with db() as c:
        c.execute(
            "INSERT INTO naeqo_enquiries (id, org_id, topic, tracking_code, status, created_at) VALUES (?, ?, ?, ?, 'Received (Sandbox)', ?)",
            (eid, user["org_id"], payload.topic.strip(), tracking, int(time.time())),
        )
    return {"id": eid, "tracking_code": tracking, "status": "Received (Sandbox)"}


# --- Vëqzi ---
class VeqziInvitePayload(BaseModel):
    invitee_email: str = Field(..., min_length=3, max_length=180)


class VeqziAgentPayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    scope: str = Field(..., min_length=1, max_length=200)


@app.get("/api/veqzi/state")
def veqzi_state(user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "veqzi")
    with db() as c:
        invites = [dict(r) for r in c.execute("SELECT * FROM veqzi_invites WHERE org_id = ?", (user["org_id"],)).fetchall()]
        agents = [dict(r) for r in c.execute("SELECT * FROM veqzi_agents WHERE org_id = ?", (user["org_id"],)).fetchall()]
        sessions = [dict(r) for r in c.execute("SELECT token_hash, is_founder, expires_at, created_at FROM sessions WHERE user_id = ?", (user["id"],)).fetchall()]
    return {"invites": invites, "agents": agents, "sessions": sessions}


@app.post("/api/veqzi/invites")
def veqzi_invite(payload: VeqziInvitePayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "veqzi")
    raw_code = f"VQZ-{secrets.token_urlsafe(12)}"
    now = int(time.time())
    vid = f"vinv-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO invites (code_hash, org_id, invited_email, expires_at, used, revoked, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)",
            (digest(raw_code), user["org_id"], email(payload.invitee_email), now + 86400 * 3, now),
        )
        c.execute(
            "INSERT INTO veqzi_invites (id, org_id, invitee_email, code_preview, single_use, used, created_at) VALUES (?, ?, ?, ?, 1, 0, ?)",
            (vid, user["org_id"], email(payload.invitee_email), raw_code, now),
        )
    return {"id": vid, "code": raw_code, "single_use": True}


@app.post("/api/veqzi/agents")
def veqzi_create_agent(payload: VeqziAgentPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "veqzi")
    aid = f"agt-{secrets.token_hex(5)}"
    with db() as c:
        c.execute(
            "INSERT INTO veqzi_agents (id, org_id, name, scope, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)",
            (aid, user["org_id"], payload.name.strip(), payload.scope.strip(), int(time.time())),
        )
    return {"id": aid, "status": "active"}


@app.post("/api/veqzi/agents/{agent_id}/revoke")
def veqzi_revoke_agent(agent_id: str, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "veqzi")
    with db() as c:
        cur = c.execute("UPDATE veqzi_agents SET status = 'revoked' WHERE id = ? AND org_id = ?", (agent_id, user["org_id"]))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Agent identity not found.")
    return {"id": agent_id, "status": "revoked"}


# --- Sharim ---
class SharimCardPayload(BaseModel):
    essentials_enabled: bool
    essentials_budget: float = Field(..., ge=0)
    ritual_enabled: bool
    ritual_budget: float = Field(..., ge=0)
    curated_enabled: bool
    curated_budget: float = Field(..., ge=0)
    founder_enabled: bool
    founder_budget: float = Field(..., ge=0)


@app.get("/api/sharim/card")
def sharim_get(user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "sharim")
    with db() as c:
        row = c.execute("SELECT * FROM sharim_card WHERE org_id = ?", (user["org_id"],)).fetchone()
    if not row:
        return {
            "essentials_enabled": True, "essentials_budget": 500.0,
            "ritual_enabled": True, "ritual_budget": 300.0,
            "curated_enabled": True, "curated_budget": 1000.0,
            "founder_enabled": False, "founder_budget": 2500.0,
        }
    return dict(row)


@app.put("/api/sharim/card")
def sharim_save(payload: SharimCardPayload, user: dict = Depends(get_current_user)):
    enforce_platform_access(user, "sharim")
    now = int(time.time())
    with db() as c:
        c.execute(
            """
            INSERT INTO sharim_card (
                org_id, essentials_enabled, essentials_budget,
                ritual_enabled, ritual_budget, curated_enabled, curated_budget,
                founder_enabled, founder_budget, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (org_id) DO UPDATE SET
                essentials_enabled = EXCLUDED.essentials_enabled,
                essentials_budget = EXCLUDED.essentials_budget,
                ritual_enabled = EXCLUDED.ritual_enabled,
                ritual_budget = EXCLUDED.ritual_budget,
                curated_enabled = EXCLUDED.curated_enabled,
                curated_budget = EXCLUDED.curated_budget,
                founder_enabled = EXCLUDED.founder_enabled,
                founder_budget = EXCLUDED.founder_budget,
                updated_at = EXCLUDED.updated_at
            """,
            (
                user["org_id"],
                int(payload.essentials_enabled), payload.essentials_budget,
                int(payload.ritual_enabled), payload.ritual_budget,
                int(payload.curated_enabled), payload.curated_budget,
                int(payload.founder_enabled), payload.founder_budget,
                now,
            ),
        )
    return {"ok": True}


# --- Founder Administration (/founder/) ---
class FounderAuthPayload(BaseModel):
    email: str
    password: str
    totp_code: str


class FounderInvitePayload(BaseModel):
    invited_email: str
    org_id: str = "org-default"
    ttl_seconds: int = 86400


class FounderRevokePayload(BaseModel):
    code: str


class FounderOrgPlatformsPayload(BaseModel):
    allowed_platforms: list[str]


class FounderUserStatusPayload(BaseModel):
    status: str


@app.post("/api/founder/auth")
def founder_auth(payload: FounderAuthPayload, request: Request, response: Response):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"founder:{client_ip}:{email(payload.email)}", max_attempts=5, window_sec=60)
    if not OWNER_EMAIL or email(payload.email) != OWNER_EMAIL:
        raise HTTPException(status_code=403, detail="Invalid owner credentials.")
    if not verify_totp_6digit(payload.totp_code):
        raise HTTPException(status_code=401, detail="Valid 6-digit authenticator code required.")

    now = int(time.time())
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE email = ?", (OWNER_EMAIL,)).fetchone()
        if not user:
            if len(payload.password) < 12:
                raise HTTPException(status_code=400, detail="Owner password must be at least 12 characters.")
            uid = f"usr-founder-{secrets.token_hex(4)}"
            c.execute(
                "INSERT INTO users (id, email, full_name, org_id, role, password_hash, status, created_at) VALUES (?, ?, 'Founder Operator', 'org-founder', 'founder', ?, 'active', ?)",
                (uid, OWNER_EMAIL, hash_password(payload.password), now),
            )
            user = c.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        else:
            if not verify_password(payload.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail="Invalid owner credentials.")
        token = secrets.token_urlsafe(32)
        c.execute(
            "INSERT INTO sessions (token_hash, user_id, is_founder, expires_at, created_at) VALUES (?, ?, 1, ?, ?)",
            (digest(token), user["id"], now + 3600 * 12, now),
        )

    log_activity(OWNER_EMAIL, "founder_signin", "Founder signed in with 6-digit authenticator code", "info")
    response.set_cookie(key="avelis_session", value=token, httponly=True, samesite="lax", path="/")
    return {"ok": True, "redirect": "/founder/"}


@app.get("/api/founder/overview")
def founder_overview(founder: dict = Depends(require_founder)):
    with db() as c:
        requests_rows = [dict(r) for r in c.execute("SELECT * FROM access_requests ORDER BY created_at DESC").fetchall()]
        orgs = [dict(r) for r in c.execute("SELECT * FROM organizations").fetchall()]
        users = [dict(r) for r in c.execute("SELECT id, email, full_name, org_id, role, status, created_at FROM users").fetchall()]
        invites = [dict(r) for r in c.execute("SELECT code_hash, org_id, invited_email, expires_at, used, revoked, created_at FROM invites").fetchall()]
        logs = [dict(r) for r in c.execute("SELECT * FROM activity_logs ORDER BY created_at DESC LIMIT 100").fetchall()]
    return {"access_requests": requests_rows, "organizations": orgs, "users": users, "invites": invites, "activity_logs": logs}


@app.post("/api/founder/requests/{req_id}/{decision}")
def founder_decide_request(req_id: str, decision: str, founder: dict = Depends(require_founder)):
    if decision not in {"approve", "reject"}:
        raise HTTPException(status_code=400, detail="Decision must be approve or reject.")
    new_status = "approved" if decision == "approve" else "rejected"
    with db() as c:
        cur = c.execute("UPDATE access_requests SET status = ? WHERE id = ?", (new_status, req_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Request not found.")
    log_activity(founder["email"], f"request_{new_status}", f"Request {req_id} -> {new_status}", "info")
    return {"id": req_id, "status": new_status}


@app.post("/api/founder/invites")
def founder_generate_invite(payload: FounderInvitePayload, founder: dict = Depends(require_founder)):
    raw_code = f"INV-{secrets.token_urlsafe(12)}"
    now = int(time.time())
    with db() as c:
        c.execute(
            "INSERT INTO invites (code_hash, org_id, invited_email, expires_at, used, revoked, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)",
            (digest(raw_code), payload.org_id, email(payload.invited_email), now + max(60, payload.ttl_seconds), now),
        )
    log_activity(founder["email"], "invite_created", f"Generated invite for {email(payload.invited_email)}", "info")
    return {"code": raw_code, "expires_in": max(60, payload.ttl_seconds)}


@app.post("/api/founder/invites/revoke")
def founder_revoke_invite(payload: FounderRevokePayload, founder: dict = Depends(require_founder)):
    with db() as c:
        cur = c.execute("UPDATE invites SET revoked = 1 WHERE code_hash = ?", (digest(payload.code.strip()),))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Invite code not found.")
    log_activity(founder["email"], "invite_revoked", "Revoked invitation code", "warning")
    return {"ok": True}


@app.put("/api/founder/organizations/{org_id}/platforms")
def founder_set_org_platforms(org_id: str, payload: FounderOrgPlatformsPayload, founder: dict = Depends(require_founder)):
    filtered = [p for p in payload.allowed_platforms if p in ALL_WORKSPACE_PLATFORMS]
    with db() as c:
        cur = c.execute("UPDATE organizations SET allowed_platforms = ? WHERE id = ?", (json.dumps(filtered), org_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Organization not found.")
    log_activity(founder["email"], "org_platforms_updated", f"{org_id} -> {filtered}", "info")
    return {"org_id": org_id, "allowed_platforms": filtered}


@app.put("/api/founder/users/{user_id}/status")
def founder_set_user_status(user_id: str, payload: FounderUserStatusPayload, founder: dict = Depends(require_founder)):
    if payload.status not in {"active", "suspended"}:
        raise HTTPException(status_code=400, detail="Status must be active or suspended.")
    with db() as c:
        cur = c.execute("UPDATE users SET status = ? WHERE id = ?", (payload.status, user_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="User not found.")
    log_activity(founder["email"], "user_status_changed", f"{user_id} -> {payload.status}", "warning" if payload.status == "suspended" else "info")
    return {"user_id": user_id, "status": payload.status}


@app.post("/api/founder/reset-demo-sessions")
def founder_reset_demo_sessions(founder: dict = Depends(require_founder)):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE is_founder = 0")
        c.execute("DELETE FROM avezqi_items WHERE org_id = 'org-default'")
        c.execute("DELETE FROM mevqi_messages WHERE org_id = 'org-default'")
        c.execute("DELETE FROM mevqi_tasks WHERE org_id = 'org-default'")
        c.execute("DELETE FROM naeqo_plans WHERE org_id = 'org-default'")
        c.execute("DELETE FROM veqzi_agents WHERE org_id = 'org-default'")
    log_activity(founder["email"], "demo_sessions_reset", "Cleared non-founder sessions and sandbox demo records", "warning")
    return {"ok": True}


# --- Static & Page Serving ---
BRAND_META = {
    "avezqi": {"name": "Avëzqi", "tagline": "Intelligence Behind Every Connection.", "accent": "#1d4ed8"},
    "mevqi": {"name": "Mëvqi", "tagline": "Exploring Both Worlds.", "accent": "#0f766e"},
    "naeqo": {"name": "Naëqo", "tagline": "A Free Connection Everywhere Possible.", "accent": "#0369a1"},
    "ezqir": {"name": "Ëzqir", "tagline": "Within The Walls.", "accent": "#334155"},
    "veqzi": {"name": "Vëqzi", "tagline": "Your Identity. Your Authority.", "accent": "#6d28d9"},
    "sharim": {"name": "Sharim", "tagline": "Live Fully With Every Connected Purchase.", "accent": "#b45309"},
}


def render_page(title: str, tagline: str, accent: str, body_html: str, is_ezqir: bool = False) -> str:
    if is_ezqir:
        auth_block = (
            '<section aria-label="Restricted Access">'
            '<h2>Restricted Operator Environment</h2>'
            '<p>No public sign-up, sign-in or request-access form is available on Ëzqir.</p>'
            '</section>'
        )
        nav_auth = ""
    else:
        nav_auth = (
            '<nav aria-label="Account actions">'
            '<a href="#signin">Sign in</a> '
            '<a href="#signup">Sign up</a> '
            '<a href="#invite">Invitation code</a> '
            '<a href="#request-access">Request access</a>'
            '</nav>'
        )
        auth_block = """
        <section id="signin">
          <h2>Sign in</h2>
          <form id="signin-form" data-endpoint="/api/auth/signin">
            <label>Email <input type="email" name="email" required /></label>
            <label>Password <input type="password" name="password" required /></label>
            <button type="submit">Sign in</button>
          </form>
        </section>
        <section id="signup">
          <h2>Sign up (no invitation code required)</h2>
          <form id="signup-form" data-endpoint="/api/auth/signup">
            <label>Full name <input type="text" name="full_name" required /></label>
            <label>Email <input type="email" name="email" required /></label>
            <label>Organization <input type="text" name="company" required /></label>
            <label>Password (min 12 characters) <input type="password" name="password" minlength="12" required /></label>
            <button type="submit">Create account</button>
          </form>
        </section>
        <section id="invite">
          <h2>Sign up with invitation code</h2>
          <form id="invite-form" data-endpoint="/api/auth/signup">
            <label>Invitation code <input type="text" name="invite_code" required /></label>
            <label>Full name <input type="text" name="full_name" required /></label>
            <label>Email <input type="email" name="email" required /></label>
            <label>Organization <input type="text" name="company" required /></label>
            <label>Password (min 12 characters) <input type="password" name="password" minlength="12" required /></label>
            <button type="submit">Join with code</button>
          </form>
        </section>
        <section id="request-access">
          <h2>Request access</h2>
          <form id="request-form" data-endpoint="/api/access-requests">
            <label>Full name <input type="text" name="full_name" required /></label>
            <label>Email <input type="email" name="email" required /></label>
            <label>Organization <input type="text" name="organization" required /></label>
            <label>Product <input type="text" name="product" required /></label>
            <button type="submit">Request access</button>
          </form>
        </section>
        """

    footer_html = (
        '<footer>'
        '<img src="/walkthroughs/img/sharim-card-art.webp" alt="Ditheka Intelligence logo" class="logo-mark" />'
        '<p>Belong. Connect For A Smarter Tomorrow.</p>'
        '<p>Prospective hardware evaluations (Apple, Samsung, Google, Nothing, CMF) and sandbox environments are labelled as such.</p>'
        '</footer>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title} — {tagline}</title>
  <link rel="stylesheet" href="/assets/styles.css" />
  <script src="/assets/app.js" defer></script>
</head>
<body style="--accent:{accent};">
  <header>
    <a href="/" class="brand-logo">{title}</a>
    <p class="tagline">{tagline}</p>
    {nav_auth}
    <nav aria-label="Brands">
      <a href="/">Avëzqi</a>
      <a href="/mevqi/">Mëvqi</a>
      <a href="/naeqo/">Naëqo</a>
      <a href="/veqzi/">Vëqzi</a>
      <a href="/sharim/">Sharim</a>
      <a href="/ezqir/">Ëzqir</a>
      <a href="/walkthroughs/">Walkthroughs</a>
      <a href="/app.html">App</a>
    </nav>
  </header>
  <main>
    <div id="status-banner" role="status" aria-live="polite"></div>
    {body_html}
    {auth_block}
  </main>
  {footer_html}
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def home_page():
    body = """
    <section>
      <h1>Avëzqi</h1>
      <p>Intelligence Behind Every Connection.</p>
      <p>Sandbox demonstration environment. No live phone service, live payments, or signed carrier/hardware partnerships.</p>
    </section>
    <section>
      <h2>See Avëzqi in action</h2>
      <p>Walkthrough screens and documentation available under <a href="/walkthroughs/">Walkthroughs</a>.</p>
    </section>
    """
    return render_page("Avëzqi", BRAND_META["avezqi"]["tagline"], BRAND_META["avezqi"]["accent"], body)


@app.get("/{brand}/", response_class=HTMLResponse)
def brand_page(brand: str):
    key = brand.lower()
    if key not in BRAND_META:
        raise HTTPException(status_code=404, detail="Page not found.")
    meta = BRAND_META[key]
    action_body = f"""
    <section>
      <h1>{meta['name']}</h1>
      <p>{meta['tagline']}</p>
      <p>Sandbox environment. Prospective manufacturers (Apple, Samsung, Google, Nothing, CMF) are evaluated as prospective only.</p>
    </section>
    <section>
      <h2>See {meta['name']} in action</h2>
      <p>Inspect screens and PDF walkthroughs in <a href="/walkthroughs/">Walkthroughs</a>.</p>
    </section>
    """
    return render_page(meta["name"], meta["tagline"], meta["accent"], action_body, is_ezqir=(key == "ezqir"))


@app.get("/walkthroughs/", response_class=HTMLResponse)
def walkthroughs_page():
    collections = [
        ("Avëzqi", "avezqi"),
        ("Mëvqi", "mevqi"),
        ("Naëqo", "naeqo"),
        ("Ëzqir", "ezqir"),
        ("Vëqzi", "veqzi"),
        ("Sharim", "sharim"),
        ("BioID", "bioid"),
        ("Website accounts", "public-accounts"),
        ("Founder administration", "founder-admin"),
    ]
    items_html = "".join(
        f'<li><strong>{label}</strong> — '
        f'<a href="/walkthroughs/img/{slug}/">Screens</a> · '
        f'<a href="/walkthroughs/pdf/{slug}.pdf" download>Download PDF</a></li>'
        for label, slug in collections
    )
    body = f"""
    <section>
      <h1>Walkthroughs</h1>
      <p>Includes Sign in, Sign up, Invitation code, and Request access screens across platforms (Ëzqir: restricted sign-in only).</p>
      <ul>{items_html}</ul>
    </section>
    """
    return render_page("Walkthroughs", "Design Screens & PDFs", "#1e293b", body)


@app.get("/app.html", response_class=HTMLResponse)
def app_html_page():
    body = """
    <section>
      <h1>Avelis Account &amp; Workspace Entry</h1>
      <p>Standard sign-up never requires an invitation code.</p>
    </section>
    """
    return render_page("App", "Intelligence Behind Every Connection.", "#1d4ed8", body)


@app.get("/workspace/", response_class=HTMLResponse)
def workspace_page():
    body = """
    <section id="workspace-root">
      <h1>Workspace</h1>
      <p>Available platforms: Avëzqi, Mëvqi, Naëqo, Vëqzi, Sharim (Ëzqir hidden for standard accounts).</p>
      <div id="workspace-platforms"></div>
      <div id="workspace-tools"></div>
    </section>
    """
    return render_page("Workspace", "Intelligence Behind Every Connection.", "#0f172a", body)


@app.get("/founder/", response_class=HTMLResponse)
def founder_page():
    body = """
    <section id="founder-login-section">
      <h1>Founder Administration</h1>
      <p>Requires owner sign-in plus a 6-digit authenticator code.</p>
      <form id="founder-auth-form">
        <label>Owner Email <input type="email" name="email" required /></label>
        <label>Password <input type="password" name="password" required /></label>
        <label>6-Digit Authenticator Code <input type="text" name="totp_code" pattern="\d{6}" maxlength="6" required /></label>
        <button type="submit">Authenticate Founder</button>
      </form>
    </section>
    <section id="founder-console" hidden>
      <h2>Founder Controls</h2>
      <div id="founder-data"></div>
    </section>
    """
    return render_page("Founder Administration", "Restricted Operator Console", "#111827", body, is_ezqir=True)


if PUBLIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="public")
