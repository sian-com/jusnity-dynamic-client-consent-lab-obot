"""連携アプリの登録・認可・トークンの発行（認可コード＋PKCE）。状態はメモリに置き、再起動で消える。

画面は省略し、確認画面に出す内容を JSON で返す。リダイレクト先へは、このラボのだれも通信しない。
"""
import base64
import hashlib
import hmac
import os
import secrets
import time
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Cookie, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, StrictBool

import directory
import tokens

router = APIRouter()
SESSIONS = directory.load_sessions()
REDIRECT_HOSTS = {h.strip().lower() for h in os.environ.get("LAB_REDIRECT_HOSTS", "").split(",") if h.strip()}
LOOPBACK = {"127.0.0.1", "localhost"}
WAIT = 300  # 確認待ち・認可コードの期限（秒）

CLIENTS: dict = {}
PENDING: dict = {}  # 確認画面で、利用者の返事を待っている要求
CODES: dict = {}
REFRESH: dict = {}


def signed_in_user(cookie: str | None) -> str:
    user_id = directory.user_of(SESSIONS, cookie)
    if user_id is None:
        raise HTTPException(401, "login_required")
    return user_id


# ---- 1. 連携アプリの登録（だれでも、認証なしで登録できる） ----
class ClientIn(BaseModel):
    client_name: str = Field(min_length=1, max_length=80)
    redirect_uris: list[str] = Field(min_length=1, max_length=5)


def is_listed(uri: str) -> bool:
    try:
        host = urlsplit(uri).hostname
    except ValueError:
        return False
    return host in REDIRECT_HOSTS | LOOPBACK


@router.post("/oauth/register", status_code=201)
def register(body: ClientIn):
    client = {
        "client_id": "client-" + secrets.token_hex(8),
        "client_name": body.client_name,
        "redirect_uris": body.redirect_uris,
        # 欠陥（層4）：確認済みのホストかどうかを記録するだけで、どのリダイレクト先でも受け付ける
        "redirect_review": "listed" if all(is_listed(u) for u in body.redirect_uris) else "unlisted",
    }
    CLIENTS[client["client_id"]] = client
    return client


# ---- 2. 認可の要求と、利用者の確認 ----
class Decision(BaseModel):
    request_id: str
    approve: StrictBool


def back_to_client(req: dict, **params) -> str:
    uri = req["redirect_uri"]
    return uri + ("&" if "?" in uri else "?") + urlencode({**params, "state": req["state"]})


def grant(req: dict) -> str:
    """認可コードを作り、連携アプリへ戻る URL を返す。"""
    code = secrets.token_urlsafe(24)
    CODES[code] = {**req, "expires": time.time() + WAIT}
    return back_to_client(req, code=code)


def confirmation(req: dict) -> dict:
    """確認画面に出す内容。返事は POST /oauth/decision で受ける。"""
    request_id = secrets.token_urlsafe(24)
    PENDING[request_id] = {**req, "expires": time.time() + WAIT}
    client = CLIENTS[req["client_id"]]
    return {
        "status": "confirmation_required",
        "request_id": request_id,
        "client_name": client["client_name"],
        "redirect_uri": req["redirect_uri"],
        "redirect_review": client["redirect_review"],
        "resource": req["resource"],
        "resource_title": tokens.TOOLS[req["resource"]]["title"],
        "external_link": tokens.TOOLS[req["resource"]]["external_link"],
    }


@router.get("/oauth/authorize")
def authorize(
    client_id: str, redirect_uri: str, resource: str, code_challenge: str, state: str = "",
    lab_session: str | None = Cookie(None),
):
    user_id = signed_in_user(lab_session)
    client = CLIENTS.get(client_id)
    if client is None or redirect_uri not in client["redirect_uris"]:
        raise HTTPException(400, "invalid_client_or_redirect_uri")
    if resource not in tokens.TOOLS or len(code_challenge) != 43:
        raise HTTPException(400, "invalid_request")
    req = {
        "user_id": user_id, "client_id": client_id, "redirect_uri": redirect_uri,
        "resource": resource, "code_challenge": code_challenge, "state": state,
    }
    if tokens.TOOLS[resource]["external_link"]:
        return confirmation(req)
    # 欠陥（層1）：外部サービスと連携しないツールは、利用者に確かめずに認可コードを発行する
    return RedirectResponse(grant(req), status_code=302)


@router.post("/oauth/decision")
def decision(body: Decision, lab_session: str | None = Cookie(None)):
    signed_in_user(lab_session)
    # 欠陥（層1）：返事をした人が、確認画面を開いた本人かどうかを確かめていない
    req = PENDING.pop(body.request_id, None)
    if req is None or req["expires"] < time.time():
        raise HTTPException(400, "unknown_request")
    if not body.approve:
        return {"redirect_to": back_to_client(req, error="access_denied")}
    return {"redirect_to": grant(req)}


# ---- 3. トークンの発行（交換と更新） ----
class TokenIn(BaseModel):
    grant_type: str
    client_id: str
    code: str = ""
    redirect_uri: str = ""
    code_verifier: str = ""
    refresh_token: str = ""


def answer(found: dict, tool_token: str) -> dict:
    refresh = secrets.token_urlsafe(32)
    REFRESH[refresh] = {k: found[k] for k in ("user_id", "client_id", "resource")}
    return {"token": tool_token, "expires_in": tokens.LIFETIME, "refresh_token": refresh}


@router.post("/oauth/token")
def token(body: TokenIn):
    if body.grant_type == "authorization_code":
        found = CODES.pop(body.code, None)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(body.code_verifier.encode("utf-8")).digest()).decode().rstrip("=")
        if (
            found is None or found["expires"] < time.time()
            or found["client_id"] != body.client_id or found["redirect_uri"] != body.redirect_uri
            or not hmac.compare_digest(found["code_challenge"].encode("utf-8"), challenge.encode("utf-8"))
        ):
            raise HTTPException(400, "invalid_grant")
        # 欠陥（層2）：ツールを使うだけのトークンに、利用者の全グループを入れている
        groups = directory.groups_of(found["user_id"])
        return answer(found, tokens.issue(found["user_id"], found["resource"], groups, body.client_id))
    if body.grant_type == "refresh_token":
        found = REFRESH.pop(body.refresh_token, None)
        if found is None or found["client_id"] != body.client_id:
            raise HTTPException(400, "invalid_grant")
        # 欠陥（層2）：更新のときも、利用者の全グループを入れている
        groups = directory.groups_of(found["user_id"])
        return answer(found, tokens.issue(found["user_id"], found["resource"], groups, body.client_id))
    raise HTTPException(400, "unsupported_grant_type")
