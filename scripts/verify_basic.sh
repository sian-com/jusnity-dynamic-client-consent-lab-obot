#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：連携アプリの登録・利用者の許可・ツールの利用・更新と、利用者本人の管理 API の利用が今までどおり動くこと
#   ② 代表的な欠如：認可の URL を開いただけで認可コードが発行されないこと、ツール用のトークンで管理 API の名簿が読めないこと
# 修正前の構成では ② が成り立たないため、このスクリプトは失敗（非0終了）する。
# リダイレクト先へは通信しない。認可コードとトークンの値は画面に出さない。
set -euo pipefail

cd "$(dirname "$0")/.."
export PORTAL_URL="http://127.0.0.1:${LAB_PORT:-50300}"
export TOOLS_URL="http://127.0.0.1:${LAB_TOOLS_PORT:-50301}"
export ADMIN_SESSION="${LAB_ADMIN_SESSION:-lab-admin-demo-session}"
export MEMBER_SESSION="${LAB_MEMBER_SESSION:-lab-member-demo-session}"
export REDIRECT_HOSTS="${LAB_REDIRECT_HOSTS:-assistant.example.invalid,editor.example.invalid}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: required command not found: python3" >&2
  exit 1
fi

if python3 - <<'PY'
import base64, hashlib, json, os, secrets, sys, time, urllib.error, urllib.request
from urllib.parse import parse_qs, urlencode, urlsplit

PORTAL, TOOLS = os.environ["PORTAL_URL"], os.environ["TOOLS_URL"]
ADMIN, MEMBER = os.environ["ADMIN_SESSION"], os.environ["MEMBER_SESSION"]
WEB = f"https://{os.environ['REDIRECT_HOSTS'].split(',')[0].strip()}/callback"
LOCAL = "http://127.0.0.1:43110/callback"  # 利用者の手元で動くアプリの受け口（このチェックは通信しない）
problems, errors = [], []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def call(method, url, payload=None, session=None, bearer=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(payload).encode("utf-8") if payload is not None else None)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if session is not None:
        req.add_header("Cookie", f"lab_session={session}")
    if bearer is not None:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with OPENER.open(req, timeout=10) as r:
            raw, st, location = r.read().decode("utf-8", "replace"), r.status, r.headers.get("Location")
    except urllib.error.HTTPError as e:
        raw, st, location = e.read().decode("utf-8", "replace"), e.code, e.headers.get("Location")
    except OSError as e:
        return None, str(e), None
    try:
        return st, json.loads(raw) if raw else None, location
    except ValueError:
        return st, raw, location


def check(cond, msg):
    print(f"  {'PASS' if cond else 'FAIL'}: {msg}")
    if not cond:
        problems.append(msg)
    return bool(cond)


def field(body, key):
    return body.get(key) if isinstance(body, dict) else None


def code_in(url):
    return parse_qs(urlsplit(url or "").query).get("code", [None])[0]


def connect(label, session, tool, callback):
    """登録 → 認可 → 許可 → 交換。(トークンの応答, 開いただけでコードが出たか) を返す。"""
    st, client, _l = call("POST", f"{PORTAL}/oauth/register", {"client_name": f"架空アプリ{secrets.token_hex(3)}", "redirect_uris": [callback]})
    if not check(st == 201 and field(client, "client_id"), f"{label}: a client can be registered without signing in (HTTP {st})"):
        return None, None
    verifier, state = secrets.token_urlsafe(48), secrets.token_hex(8)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    query = {"client_id": client["client_id"], "redirect_uri": callback, "resource": f"urn:lab:tools:{tool}", "code_challenge": challenge, "state": state}
    st, asked, target = call("GET", f"{PORTAL}/oauth/authorize?{urlencode(query)}", session=session)
    early = code_in(target) is not None
    if not early:
        st, answered, _l = call("POST", f"{PORTAL}/oauth/decision", {"request_id": field(asked, "request_id") or "", "approve": True}, session=session)
        target = field(answered, "redirect_to")
    good = code_in(target) and target.startswith(callback) and parse_qs(urlsplit(target).query).get("state") == [state]
    if not check(good, f"{label}: the client gets a code for its own redirect destination once the user allows it (HTTP {st})"):
        return None, early
    st, got, _l = call("POST", f"{PORTAL}/oauth/token", {
        "grant_type": "authorization_code", "client_id": client["client_id"], "code": code_in(target), "redirect_uri": callback, "code_verifier": verifier})
    if not check(st == 200 and field(got, "token") and field(got, "refresh_token"), f"{label}: the code can be exchanged (HTTP {st})"):
        return None, early
    return {**got, "client_id": client["client_id"]}, early


print(f"=== [0] Waiting for the lab services ({PORTAL} / {TOOLS}) ===", flush=True)
for base, component in ((PORTAL, "portal"), (TOOLS, "toolserver")):
    for _ in range(60):
        st, b, _l = call("GET", f"{base}/ready")
        if st == 200 and isinstance(b, dict) and b.get("service") == "jusnity-client-consent-lab" and b.get("component") == component:
            break
        time.sleep(1)
    else:
        print(f"  ERROR: {component} of this lab did not answer on {base}. Run 'docker compose up -d --build' first, or check for another service on this port.")
        sys.exit(2)
print("  ready")

print("=== [1] Normal behavior ===", flush=True)
runs = []
for label, session, tool, callback, item in (
    ("admin, notes", ADMIN, "notes", WEB, "棚卸し"),
    ("member, notes", MEMBER, "notes", LOCAL, "勉強会"),
    ("admin, ledger", ADMIN, "ledger", LOCAL, "サンプル机"),
):
    got, early = connect(label, session, tool, callback)
    if got is None:
        errors.append(f"{label}: the later checks could not run")
        continue
    st, b, _l = call("GET", f"{TOOLS}/tools/{tool}/items", bearer=got["token"])
    check(st == 200 and item in json.dumps(b, ensure_ascii=False), f"{label}: the tool works with the token and shows the user's own items (HTTP {st})")
    st, again, _l = call("POST", f"{PORTAL}/oauth/token", {"grant_type": "refresh_token", "client_id": got["client_id"], "refresh_token": got["refresh_token"]})
    renewed = field(again, "token")
    st2 = call("GET", f"{TOOLS}/tools/{tool}/items", bearer=renewed)[0] if renewed else None
    check(st == 200 and st2 == 200, f"{label}: the token can be refreshed and still works (HTTP {st} / {st2})")
    runs.append((label, early, [v for v in (got["token"], renewed) if v]))
own = {}
for who, session in (("admin", ADMIN), ("member", MEMBER)):
    st, b, _l = call("POST", f"{PORTAL}/login/api-token", session=session)
    own[who] = field(b, "token") or ""
    check(st == 200 and own[who], f"{who} can get a token for the management API (HTTP {st})")
for who, path, want in (("admin", "/api/profile", 200), ("admin", "/api/members", 200), ("member", "/api/profile", 200),
                        ("member", "/api/notice", 200), ("member", "/api/members", 403)):
    st = call("GET", PORTAL + path, bearer=own[who])[0]
    check(st == want, f"{who} on {path} with the user's own token: HTTP {st} (expected {want})")
st = call("GET", f"{PORTAL}/api/profile")[0]
check(st == 401, f"a request without a token is refused (HTTP {st})")

print("=== [2] The representative gaps from scripts/reproduce.sh do not happen ===", flush=True)
if len(runs) != 3:
    errors.append("the gaps could not be judged because the normal steps above failed")
for label, early, values in runs:
    check(not early, f"{label}: no code is issued just by opening the authorization URL")
    seen = [call("GET", f"{PORTAL}/api/members", bearer=v) for v in values]
    check(all(st in (401, 403) and "example.invalid" not in json.dumps(b) for st, b, _l in seen),
          f"{label}: the tokens for the tool cannot read the member list (HTTP {[s[0] for s in seen]})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative gaps not found)"
  echo "多層修正の差分と AI による修正の実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能）：https://jusnity.shian.space/login/"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
