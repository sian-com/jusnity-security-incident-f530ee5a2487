"""教材用のメッセージ配信 運用コンソール（管理画面）。すべて架空データ。

法人（テナント）の管理者がログインし、自社の利用者情報の確認や、外部の配信サービスの
チャネル（友だち数の確認）を扱う。運用担当（operator）は接続診断を使う。
"""
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
import urllib.error
import urllib.request
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
PLATFORM_URL = os.environ.get("PLATFORM_URL", "http://platform:8090")
VARIANT = os.environ.get("LAB_VARIANT", "vulnerable-main")
SERVICE_ID = "jusnity-msg-console-lab"
SESSION_TTL_SECONDS = 8 * 3600
CHANNEL_SECRETS_FILE = os.environ.get("CHANNEL_SECRETS_FILE", "/run/lab-secrets/channel_tokens.json")
LOCK_THRESHOLD = 5  # 修正（層4）：同じアカウントで連続5回失敗したらロック
LOCK_MINUTES = 15

app = FastAPI(title="Message Console Demo", docs_url=None, redoc_url=None, openapi_url=None)
SESSIONS: dict[str, dict] = {}


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=5)


def totp_code(seed: bytes, at: float, step: int = 30, digits: int = 6) -> str:
    """RFC 6238（SHA-1、30秒、6桁）のワンタイムコード。"""
    counter = int(at // step)
    mac = hmac.new(seed, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(seed: bytes, otp: Optional[str], window: int = 1) -> bool:
    if not otp or not otp.isdigit() or len(otp) != 6:
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(seed, now + d * 30), otp) for d in range(-window, window + 1))


def current_user(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    sid = authorization[len("Bearer "):].strip()
    sess = SESSIONS.get(sid)
    if not sess or sess["expires_at"] < time.time():
        SESSIONS.pop(sid, None)
        raise HTTPException(status_code=401, detail="authentication_required")
    return sess


def platform_get(path: str, channel_token: str) -> tuple[int, dict]:
    req = urllib.request.Request(f"{PLATFORM_URL}{path}")
    req.add_header("Authorization", f"Bearer {channel_token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, {}
    except Exception:
        return 502, {}


def load_channel_token(tenant_code: str) -> Optional[str]:
    # 修正（層3）：外部サービスの認証情報は DB ではなく、api だけに渡した読み取り専用ファイルから読む
    try:
        with open(CHANNEL_SECRETS_FILE, encoding="utf-8") as f:
            channels = json.load(f).get("channels", {})
    except (OSError, ValueError):
        return None
    entry = channels.get(tenant_code) or {}
    return entry.get("channel_token")


def record_auth_event(conn, username: str, tenant_code: Optional[str], result: str, reason: str) -> None:
    # 修正（層4）：ログインの成否を記録する。入力されたパスワードやワンタイムコードは記録しない
    conn.execute(
        "INSERT INTO admin_auth_events (username, tenant_code, result, reason) VALUES (%s, %s, %s, %s)",
        (username[:64], tenant_code, result, reason),
    )
    conn.commit()


def is_locked(conn, username: str) -> bool:
    # 修正（層4）：最後の成功より後に LOCK_MINUTES 分以内で連続 LOCK_THRESHOLD 回失敗していたら、
    # 最後の失敗から LOCK_MINUTES 分間ロックする
    row = conn.execute(
        """
        WITH recent_failures AS (
            SELECT created_at
              FROM admin_auth_events
             WHERE username = %s
               AND result = 'failure'
               AND created_at > coalesce(
                     (SELECT max(created_at) FROM admin_auth_events WHERE username = %s AND result = 'success'),
                     '-infinity'::timestamptz)
             ORDER BY created_at DESC
             LIMIT %s
        )
        SELECT coalesce(
            count(*) >= %s
            AND max(created_at) > now() - make_interval(mins => %s)
            AND max(created_at) - min(created_at) <= make_interval(mins => %s),
            false
        ) AS locked
          FROM recent_failures
        """,
        (username[:64], username[:64], LOCK_THRESHOLD, LOCK_THRESHOLD, LOCK_MINUTES, LOCK_MINUTES),
    ).fetchone()
    return bool(row["locked"])


@app.get("/ready")
def ready():
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1")
    except psycopg.Error:
        return JSONResponse(status_code=503, content={"service": SERVICE_ID, "variant": VARIANT, "db": False})
    return {"service": SERVICE_ID, "variant": VARIANT, "db": True}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>運用コンソール（教材用）</title></head>"
        "<body><h1>メッセージ配信 運用コンソール（教材用・架空データ）</h1>"
        "<p>管理画面 API：POST /admin/api/login（username, password, otp）</p></body></html>"
    )


@app.post("/admin/api/login")
def login(body: LoginIn):
    username = body.username[:64]
    with get_conn() as conn:
        # 修正（層4）：同一アカウントへの並列ログイン試行によるロック判定の競合（TOCTOU）を防ぐ
        conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (username,))
        if is_locked(conn, username):
            record_auth_event(conn, username, None, "blocked", "account_locked")
            raise HTTPException(status_code=423, detail="account_locked")
        row = conn.execute(
            """
            SELECT user_id, username, display_name, tenant_code, role, mfa_seed, mfa_enabled
              FROM admin_users
             WHERE username = %s AND password_hash = crypt(%s, password_hash)
            """,
            (username, body.password),
        ).fetchone()
        if not row:
            record_auth_event(conn, username, None, "failure", "bad_password")
            raise HTTPException(status_code=401, detail="invalid_credentials")
        # 修正（層1）：パスワードに加えてワンタイムコード（TOTP）を必須にする
        if not row["mfa_enabled"] or not verify_totp(bytes(row["mfa_seed"]), body.otp):
            record_auth_event(conn, username, row["tenant_code"], "failure", "bad_otp" if body.otp else "missing_otp")
            raise HTTPException(status_code=401, detail="mfa_required")
        record_auth_event(conn, username, row["tenant_code"], "success", "password_and_otp")
    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = {
        "user_id": row["user_id"],
        "username": row["username"],
        "display_name": row["display_name"],
        "tenant_code": row["tenant_code"],
        "role": row["role"],
        "expires_at": time.time() + SESSION_TTL_SECONDS,
    }
    return {"ok": True, "session": sid, "username": row["username"], "role": row["role"], "tenant_code": row["tenant_code"]}


@app.post("/admin/api/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    current_user(authorization)
    SESSIONS.pop(authorization[len("Bearer "):].strip(), None)
    return {"ok": True}


@app.get("/admin/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    u = current_user(authorization)
    return {"username": u["username"], "display_name": u["display_name"], "role": u["role"], "tenant_code": u["tenant_code"]}


@app.get("/admin/api/members")
def members(authorization: Optional[str] = Header(default=None)):
    u = current_user(authorization)
    if u["role"] != "tenant_admin":
        raise HTTPException(status_code=403, detail="tenant_admin_only")
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT member_id, full_name, email, phone, address FROM tenant_members WHERE tenant_code = %s ORDER BY member_id",
            (u["tenant_code"],),
        ).fetchall()
    return {"tenant_code": u["tenant_code"], "members": rows}


@app.get("/admin/api/channel/followers-count")
def followers_count(authorization: Optional[str] = Header(default=None)):
    u = current_user(authorization)
    if u["role"] != "tenant_admin":
        raise HTTPException(status_code=403, detail="tenant_admin_only")
    token = load_channel_token(u["tenant_code"])
    if not token:
        raise HTTPException(status_code=404, detail="channel_not_configured")
    status, data = platform_get("/v1/followers", token)
    if status != 200:
        raise HTTPException(status_code=502, detail="platform_error")
    return {"tenant_code": u["tenant_code"], "channel_id": data.get("channel_id"), "follower_count": len(data.get("followers", []))}


@app.get("/admin/api/system/diagnostics")
def diagnostics(authorization: Optional[str] = Header(default=None)):
    # 修正（層2）：接続診断は運用担当だけ。設定値（接続文字列など）は返さず、状態だけを返す
    u = current_user(authorization)
    if u["role"] != "operator":
        raise HTTPException(status_code=403, detail="operator_only")
    db_ok = True
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1")
    except psycopg.Error:
        db_ok = False
    try:
        with urllib.request.urlopen(f"{PLATFORM_URL}/ready", timeout=3) as r:
            platform_ok = r.status == 200
    except Exception:
        platform_ok = False
    return {
        "service": SERVICE_ID,
        "db_ok": db_ok,
        "platform_ok": platform_ok,
        "config": {
            "database": "configured",
            "platform_url": PLATFORM_URL,
            "python": sys.version.split()[0],
        },
    }
