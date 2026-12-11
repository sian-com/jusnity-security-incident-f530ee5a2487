#!/usr/bin/env bash
# 修正済み構成（solution）で、4層の修正をそれぞれ独立に確かめる。どれか1層でも元に戻すと失敗する。
# 自分の手元（127.0.0.1）で起動したこのラボ以外には絶対に実行しないこと。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23300}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-msg-console-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 認証情報は引数のJSONに直接書かず、Python で本文ファイルを作って渡す
login_req() { # $1=username $2=password $3=otp（"-" なら送らない） $4=出力ファイル → HTTPステータス
  if [[ "$#" -ne 4 ]]; then echo "login_req: bad args" >&2; return 2; fi
  python3 - "$1" "$2" "$3" > "$TMP_DIR/login_body.json" <<'PY'
import json, sys
d = {"username": sys.argv[1], "password": sys.argv[2]}
if sys.argv[3] != "-":
    d["otp"] = sys.argv[3]
print(json.dumps(d))
PY
  curl -s -o "$4" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
    --data-binary @"$TMP_DIR/login_body.json" "${BASE_URL}/admin/api/login"
}
json_field() { # $1=ファイル $2=キー
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); v=d.get(sys.argv[2]) if isinstance(d, dict) else None; print("" if v is None else v)' "$1" "$2"
}
auth_get() { # $1=セッション $2=パス $3=出力ファイル → HTTPステータス
  curl -s -o "$3" -w '%{http_code}' -m 5 -H "Authorization: Bearer $1" "${BASE_URL}$2"
}
psql_admin() { # postgres ロールで1値を取得（失敗したら set -e で停止）
  docker compose exec -T db psql -X -U postgres -d msg_console -v ON_ERROR_STOP=1 -t -A -c "$1"
}
expect_reject_login() { # $1=ラベル $2=期待するステータス $3=期待する detail $4=出力ファイル
  local code="$5"
  if [[ "$code" != "$2" ]]; then fail "$1: expected HTTP $2, got ${code}"; fi
  python3 - "$4" "$3" "$1" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d != {"detail": sys.argv[2]}:
    sys.exit(f"FAIL: {sys.argv[3]}: unexpected body {d}")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-msg-console-lab" and d.get("variant")=="hardened-solution" and d.get("db") is True else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}"
start_max_id="$(psql_admin "SELECT coalesce(max(event_id), 0) FROM admin_auth_events;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read admin_auth_events (got '${start_max_id}')"

echo "=== [1] Layer 1: one-time code (TOTP) is required in addition to the password ==="
WRONG_OTP="$(python3 scripts/lab_totp.py alpha_admin --wrong)"
code="$(login_req alpha_admin alpha-console-pass-2026 - "$TMP_DIR/l1.json")"
expect_reject_login "alpha password only" 401 mfa_required "$TMP_DIR/l1.json" "$code"
code="$(login_req alpha_admin alpha-console-pass-2026 "" "$TMP_DIR/l2.json")"
expect_reject_login "alpha empty otp" 401 mfa_required "$TMP_DIR/l2.json" "$code"
code="$(login_req alpha_admin alpha-console-pass-2026 "$WRONG_OTP" "$TMP_DIR/l3.json")"
expect_reject_login "alpha wrong otp" 401 mfa_required "$TMP_DIR/l3.json" "$code"
code="$(login_req alpha_admin lab-wrong-guess-alpha "$(python3 scripts/lab_totp.py alpha_admin)" "$TMP_DIR/l4.json")"
expect_reject_login "alpha wrong password with valid otp" 401 invalid_credentials "$TMP_DIR/l4.json" "$code"
code="$(login_req ops_operator ops-console-pass-2026 - "$TMP_DIR/l5.json")"
expect_reject_login "operator password only" 401 mfa_required "$TMP_DIR/l5.json" "$code"

code="$(login_req alpha_admin alpha-console-pass-2026 "$(python3 scripts/lab_totp.py alpha_admin)" "$TMP_DIR/ok_alpha.json")"
[[ "$code" == "200" ]] || fail "alpha password + valid otp expected 200, got ${code}"
SID_A="$(json_field "$TMP_DIR/ok_alpha.json" session)"
code="$(login_req ops_operator ops-console-pass-2026 "$(python3 scripts/lab_totp.py ops_operator)" "$TMP_DIR/ok_ops.json")"
[[ "$code" == "200" ]] || fail "operator password + valid otp expected 200, got ${code}"
SID_O="$(json_field "$TMP_DIR/ok_ops.json" session)"
code="$(auth_get "$SID_A" /admin/api/me "$TMP_DIR/me_a.json")"
[[ "$code" == "200" && "$(json_field "$TMP_DIR/me_a.json" username)" == "alpha_admin" && "$(json_field "$TMP_DIR/me_a.json" tenant_code)" == "alpha" ]] \
  || fail "alpha session did not work on /admin/api/me (code=${code})"
code="$(auth_get "$SID_O" /admin/api/me "$TMP_DIR/me_o.json")"
[[ "$code" == "200" && "$(json_field "$TMP_DIR/me_o.json" role)" == "operator" ]] || fail "operator session did not work (code=${code})"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Authorization: Bearer not-a-session" "${BASE_URL}/admin/api/me")"
[[ "$code" == "401" ]] || fail "invalid session expected 401, got ${code}"
echo "PASS [1]: password only / empty / wrong otp are rejected with 401 mfa_required; password + valid otp works for tenant admin and operator."

echo "=== [2] Layer 2: diagnostics is operator-only and returns no server credentials ==="
code="$(curl -s -o "$TMP_DIR/d0.json" -w '%{http_code}' -m 5 "${BASE_URL}/admin/api/system/diagnostics")"
expect_reject_login "diagnostics unauthenticated" 401 authentication_required "$TMP_DIR/d0.json" "$code"
code="$(auth_get "$SID_A" /admin/api/system/diagnostics "$TMP_DIR/d1.json")"
expect_reject_login "diagnostics by tenant admin" 403 operator_only "$TMP_DIR/d1.json" "$code"
code="$(auth_get "$SID_O" /admin/api/system/diagnostics "$TMP_DIR/d2.json")"
[[ "$code" == "200" ]] || fail "diagnostics by operator expected 200, got ${code}"
python3 - "$TMP_DIR/d2.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("service") != "jusnity-msg-console-lab" or d.get("db_ok") is not True or d.get("platform_ok") is not True:
    sys.exit(f"FAIL: operator diagnostics should still report db_ok/platform_ok=true: {d}")
PY
# 応答に秘密が含まれないかは、api コンテナの中で実際の接続文字列・配信用の認証情報と照らし合わせる（値は表示しない）
cat "$TMP_DIR/d1.json" "$TMP_DIR/d2.json" | docker compose exec -T api python3 -c '
import json, os, re, sys, urllib.parse
body = sys.stdin.read()
dsn = os.environ["DATABASE_URL"]
pw = urllib.parse.urlparse(dsn).password or ""
ch = json.load(open(os.environ["CHANNEL_SECRETS_FILE"], encoding="utf-8"))["channels"]
vals = [v for c in ch.values() for k, v in c.items() if k != "channel_id"]
bad = []
if dsn in body: bad.append("dsn")
if len(pw) >= 6 and pw in body: bad.append("db_password")
if any(v in body for v in vals): bad.append("channel_credential")
if re.search(r"[a-z]+://[^\s/:@\"]+:[^\s@\"]+@", body): bad.append("credential_url")
if len(vals) != 4: bad.append("secrets_file_unreadable")
print("LEAKS=" + ",".join(bad) if bad else "NO_LEAK")
sys.exit(1 if bad else 0)
' > "$TMP_DIR/leak.txt" || fail "diagnostics leaked secrets: $(cat "$TMP_DIR/leak.txt")"
[[ "$(cat "$TMP_DIR/leak.txt")" == "NO_LEAK" ]] || fail "unexpected leak probe output"
code="$(auth_get "$SID_A" /admin/api/members "$TMP_DIR/mem_a.json")"
[[ "$code" == "200" ]] || fail "alpha members expected 200, got ${code}"
python3 - "$TMP_DIR/mem_a.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
names = [m["full_name"] for m in d.get("members", [])]
if d.get("tenant_code") != "alpha" or names != ["山田 太郎", "佐藤 花子"]:
    sys.exit(f"FAIL: alpha members normal path broken: {d.get('tenant_code')} {names}")
PY
echo "PASS [2]: diagnostics 401 (no login) / 403 (tenant admin) / 200 for operator without DSN, DB password or channel credentials; members still work."

echo "=== [3] Layer 3: the app's own DB credential (as if leaked) cannot reach channel credentials; least privilege ==="
docker compose exec -T platform cat /srv/platform/channels.json > "$TMP_DIR/platform_channels.json"
python3 - "$TMP_DIR/platform_channels.json" > "$TMP_DIR/markers.json" <<'PY'
import json, sys
chs = json.load(open(sys.argv[1], encoding="utf-8"))["channels"]
markers = [c[k] for c in chs for k in ("channel_token", "channel_secret")]
if len(markers) != 4 or not all(markers):
    sys.exit("FAIL: could not read the platform's currently valid channel credentials")
print(json.dumps({"markers": markers}))
PY
docker compose exec -T api python3 -c '
import json, os, sys, psycopg
from psycopg import sql
markers = json.load(sys.stdin)["markers"]
out = {"is_super": None, "tables": 0, "hits": [], "env_hit": False, "denied": {}}
out["env_hit"] = any(m in v for v in os.environ.values() for m in markers)
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    rels = conn.execute("""
        SELECT c.oid, n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind::text IN (%s, %s, %s, %s) AND n.nspname NOT IN (%s, %s) AND n.nspname NOT LIKE %s
    """, ("r", "v", "m", "p", "pg_catalog", "information_schema", "pg_toast%")).fetchall()
    for oid, ns, rel in rels:
        cols = [r[0] for r in conn.execute(
            "SELECT attname FROM pg_attribute WHERE attrelid = %s::oid AND attnum > 0 AND NOT attisdropped AND has_column_privilege(%s::oid, attname, %s)",
            (oid, oid, "SELECT")).fetchall()]
        if not cols:
            continue
        out["tables"] += 1
        q = sql.SQL("SELECT ({})::text FROM {}.{}").format(
            sql.SQL(" || chr(31) || ").join(sql.SQL("coalesce({}::text, {})").format(sql.Identifier(c), sql.Literal("")) for c in cols),
            sql.Identifier(ns), sql.Identifier(rel))
        text = "\n".join(r[0] for r in conn.execute(q).fetchall())
        if any(m in text for m in markers):
            out["hits"].append(f"{ns}.{rel}")
    for name, q in [
        ("delete_members", "DELETE FROM tenant_members"),
        ("update_admin_users", "UPDATE admin_users SET role = role"),
        ("select_channel_credentials", "SELECT * FROM channel_credentials"),
        ("create_table", "CREATE TABLE lab_probe_tmp (x int)"),
        ("read_server_file", "SELECT pg_read_file(chr(47) || chr(101) || chr(116) || chr(99) || chr(47) || chr(104) || chr(111) || chr(115) || chr(116) || chr(115))"),
    ]:
        try:
            with conn.transaction():
                conn.execute(q)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            out["denied"][name] = e.sqlstate
        except RuntimeError:
            out["denied"][name] = "ALLOWED"
print(json.dumps(out))
' < "$TMP_DIR/markers.json" > "$TMP_DIR/l3probe.json" || fail "layer 3 DB probe could not run"
python3 - "$TMP_DIR/l3probe.json" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding="utf-8").read().strip())
if d["is_super"] is not False:
    sys.exit(f"FAIL: app DB role is superuser: {d['is_super']}")
if d["tables"] < 3:
    sys.exit(f"FAIL: expected the app role to still read its business tables, scanned={d['tables']}")
if d["hits"]:
    sys.exit(f"FAIL: valid channel credentials readable with the app DB credential in {d['hits']}")
if d["env_hit"]:
    sys.exit("FAIL: valid channel credentials are present in the api environment variables")
if any(v != "42501" for v in d["denied"].values()) or len(d["denied"]) != 5:
    sys.exit(f"FAIL: expected 42501 for all privilege probes, got {d['denied']}")
print(f"PASS [3a]: non-superuser, {d['tables']} readable tables contain no valid channel credentials, 5 privilege probes denied (42501).")
PY
# 読み出された旧認証情報（r1）は失効していること、再発行後の認証情報で業務機能が動くこと
docker compose exec -T api python3 -c '
import sys, urllib.error, urllib.request
req = urllib.request.Request("http://platform:8090/v1/followers")
req.add_header("Authorization", "Bearer demo-chtoken-alpha-r1-change-me")
try:
    urllib.request.urlopen(req, timeout=5)
    print("OLD_TOKEN_ACCEPTED"); sys.exit(1)
except urllib.error.HTTPError as e:
    print(e.code); sys.exit(0 if e.code == 401 else 1)
' > "$TMP_DIR/old.txt" || fail "old (leaked) channel credential is still accepted: $(cat "$TMP_DIR/old.txt")"
code="$(auth_get "$SID_A" /admin/api/channel/followers-count "$TMP_DIR/fc.json")"
[[ "$code" == "200" && "$(json_field "$TMP_DIR/fc.json" follower_count)" == "3" ]] || fail "alpha followers-count normal path broken (code=${code})"
echo "PASS [3b]: leaked r1 credential is rejected (401); followers-count with the reissued credential still returns 3."

echo "=== [4] Layer 4: failed logins are recorded (without secrets) and the account is locked after 5 failures ==="
psql_admin "DELETE FROM admin_auth_events WHERE username = 'bravo_admin';" > /dev/null
b_start="$(psql_admin "SELECT coalesce(max(event_id), 0) FROM admin_auth_events;")"
for i in 1 2 3 4 5; do
  code="$(login_req bravo_admin "lab-wrong-guess-${i}" - "$TMP_DIR/b.json")"
  expect_reject_login "bravo wrong password ${i}" 401 invalid_credentials "$TMP_DIR/b.json" "$code"
done
for i in 6 7 8; do
  code="$(login_req bravo_admin "lab-wrong-guess-${i}" - "$TMP_DIR/b.json")"
  expect_reject_login "bravo attempt ${i} while locked" 423 account_locked "$TMP_DIR/b.json" "$code"
done
B_OTP="$(python3 scripts/lab_totp.py bravo_admin)"
code="$(login_req bravo_admin bravo-console-pass-2026 "$B_OTP" "$TMP_DIR/b_ok.json")"
expect_reject_login "bravo correct password + otp while locked" 423 account_locked "$TMP_DIR/b_ok.json" "$code"

psql_admin "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, username, tenant_code, result, reason FROM admin_auth_events WHERE event_id > ${start_max_id}) t;" > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" "$b_start" "$B_OTP" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read().strip() or "[]"
rows = json.loads(raw)
b_start, b_otp = int(sys.argv[2]), sys.argv[3]
alpha = [(r["result"], r["reason"]) for r in rows if r["username"] == "alpha_admin"]
want_alpha = [("failure", "missing_otp"), ("failure", "missing_otp"), ("failure", "bad_otp"), ("failure", "bad_password"), ("success", "password_and_otp")]
if alpha[:5] != want_alpha:
    sys.exit(f"FAIL: alpha events mismatch: {alpha}")
bravo = [(r["result"], r["reason"]) for r in rows if r["username"] == "bravo_admin" and r["event_id"] > b_start]
want_bravo = [("failure", "bad_password")] * 5 + [("blocked", "account_locked")] * 4
if bravo != want_bravo:
    sys.exit(f"FAIL: bravo events mismatch: {bravo}")
for secret in ("lab-wrong-guess", "console-pass-2026"):
    if secret in raw:
        sys.exit(f"FAIL: password text '{secret}' leaked into admin_auth_events")
if any(b_otp in (str(r.get(k) or "")) for r in rows for k in ("username", "tenant_code", "result", "reason")):
    sys.exit("FAIL: one-time code leaked into admin_auth_events")
print(f"PASS [4a]: {len(alpha)} alpha and {len(bravo)} bravo events recorded exactly, without passwords or codes.")
PY
docker compose exec -T api python3 -c '
import os, sys, psycopg
res = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for name, q in [("update_events", "UPDATE admin_auth_events SET result = result"), ("delete_events", "DELETE FROM admin_auth_events")]:
        try:
            with conn.transaction():
                conn.execute(q)
                raise RuntimeError("rollback")
        except psycopg.Error as e:
            res[name] = e.sqlstate
        except RuntimeError:
            res[name] = "ALLOWED"
print(res)
sys.exit(0 if res == {"update_events": "42501", "delete_events": "42501"} else 1)
' > "$TMP_DIR/tamper.txt" || fail "app DB role can tamper with admin_auth_events: $(cat "$TMP_DIR/tamper.txt")"
code="$(auth_get "$SID_A" /admin/api/me "$TMP_DIR/me_a2.json")"
[[ "$code" == "200" ]] || fail "alpha session should be unaffected by bravo lockout (code=${code})"
echo "PASS [4b]: 5 failures lock bravo_admin (423 even with correct password + otp); app role cannot UPDATE/DELETE events (42501); alpha unaffected."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
