#!/usr/bin/env bash
# main ブランチで、4つの観点の防御の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 架空の連携アプリと架空の利用者だけを使う。リダイレクト先へは通信せず、応答の Location を読むだけ。
# 認可コードとトークンの値は画面に出さない。続けて何度でも実行できる。
set -euo pipefail

cd "$(dirname "$0")/.."
export PORTAL_URL="http://127.0.0.1:${LAB_PORT:-50300}"
export TOOLS_URL="http://127.0.0.1:${LAB_TOOLS_PORT:-50301}"
export ADMIN_SESSION="${LAB_ADMIN_SESSION:-lab-admin-demo-session}"

python3 - <<'PY'
import base64, hashlib, json, os, secrets, sys, time, urllib.error, urllib.request
from urllib.parse import parse_qs, urlencode, urlsplit

PORTAL, TOOLS, ADMIN = os.environ["PORTAL_URL"], os.environ["TOOLS_URL"], os.environ["ADMIN_SESSION"]
CALLBACK, NOTES = "https://assistant.example.invalid/callback", "urn:lab:tools:notes"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, url, payload=None, session=None, bearer=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(payload).encode("utf-8") if payload is not None else None)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    if session:
        req.add_header("Cookie", f"lab_session={session}")
    if bearer:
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


def groups_in(value):
    part = value.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("groups")


print(f"=== [0] Waiting for the lab services ({PORTAL} / {TOOLS}) ===", flush=True)
for base, component in ((PORTAL, "portal"), (TOOLS, "toolserver")):
    for _ in range(60):
        st, b, _l = call("GET", f"{base}/ready")
        if st == 200 and isinstance(b, dict) and b.get("service") == "jusnity-client-consent-lab" and b.get("component") == component:
            break
        time.sleep(1)
    else:
        fail(f"{component} of this lab did not answer on {base} (not started, or another service on this port?)")

print("=== [1] Layer 1: opening the authorization URL is enough to issue a code ===", flush=True)
st, client, _l = call("POST", f"{PORTAL}/oauth/register", {"client_name": "架空の議事録アシスタント", "redirect_uris": [CALLBACK]})
if st != 201:
    fail(f"could not register the fictional client without signing in (HTTP {st})")
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
query = {"client_id": client["client_id"], "redirect_uri": CALLBACK, "resource": NOTES, "code_challenge": challenge, "state": secrets.token_hex(8)}
st, _b, location = call("GET", f"{PORTAL}/oauth/authorize?{urlencode(query)}", session=ADMIN)
code = parse_qs(urlsplit(location or "").query).get("code", [None])[0]
if st != 302 or not code:
    fail(f"no code was issued just by opening the URL (HTTP {st}); the user is asked first")
print(f"  a signed-in user opened the URL once -> HTTP {st}, a code was issued for {urlsplit(location).hostname}")
print("REPRODUCED Layer 1: a code is issued although the user was never asked")

print("=== [2] Layer 2: the token for one tool carries every group of the user ===", flush=True)
st, got, _l = call("POST", f"{PORTAL}/oauth/token", {
    "grant_type": "authorization_code", "client_id": client["client_id"], "code": code, "redirect_uri": CALLBACK, "code_verifier": verifier})
if st != 200:
    fail(f"the code could not be exchanged (HTTP {st})")
st, again, _l = call("POST", f"{PORTAL}/oauth/token", {"grant_type": "refresh_token", "client_id": client["client_id"], "refresh_token": got["refresh_token"]})
if st != 200:
    fail(f"the token could not be refreshed (HTTP {st})")
for label, value in (("exchange", got["token"]), ("refresh", again["token"])):
    groups = groups_in(value) or []
    if "member_admin" not in groups:
        fail(f"expected the groups for the management API in the token ({label}), got {groups}")
    print(f"  {label}: resource = {NOTES}, groups = {groups}")
print("REPRODUCED Layer 2: the tool only needs signed_in and tool_use, but the token holds the management groups too")

print("=== [3] Layer 3: the management API accepts a token issued for the tool ===", flush=True)
st, b, _l = call("GET", f"{TOOLS}/tools/notes/items", bearer=got["token"])
if st != 200:
    fail(f"the token does not work for the tool it was issued for (HTTP {st})")
st, _b, _l = call("GET", f"{TOOLS}/tools/ledger/items", bearer=got["token"])
if st != 401:
    fail(f"the tool server was expected to refuse a token for another tool (HTTP {st})")
st, b, _l = call("GET", f"{PORTAL}/api/members", bearer=got["token"])
if st != 200 or not isinstance(b, dict) or len(b.get("members", [])) != 2:
    fail(f"the management API refused the token issued for the tool (HTTP {st})")
print(f"  tool server, another tool -> HTTP 401 / management API, member list -> HTTP {st} ({len(b['members'])} fictional members)")
print("REPRODUCED Layer 3: the tool server checks the audience, but the management API does not")

print("=== [4] Layer 4: any redirect destination can be registered ===", flush=True)
other = "https://unlisted-client.example.invalid/callback"
st, b, _l = call("POST", f"{PORTAL}/oauth/register", {"client_name": "架空の未確認アプリ", "redirect_uris": [other]})
if st != 201 or b.get("redirect_review") != "unlisted":
    fail(f"the unlisted redirect destination was not registered (HTTP {st})")
print(f"  {other} -> HTTP {st}, redirect_review = {b['redirect_review']}")
print("REPRODUCED Layer 4: the portal knows that the host is not on its list, but registers it")
print("ALL DEFENSE-GAP REPRODUCTION CHECKS PASSED")
PY
