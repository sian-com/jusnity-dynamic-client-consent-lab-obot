"""架空の社内ポータル。連携アプリの認可（oauth.py）と、管理 API を1つのサーバーで持つ。"""
from fastapi import Cookie, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

import directory
import oauth
import tokens

app = FastAPI(title="lab portal", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(oauth.router)

NOTICE = {"text": "架空のお知らせ：サンプル会議室の点検は金曜日です"}


class NoticeIn(BaseModel):
    text: str = Field(min_length=1, max_length=200)


@app.get("/ready")
def ready():
    return {"status": "ok", "service": "jusnity-client-consent-lab", "component": "portal", "seed": "client-consent-v1"}


# ---- 管理 API ----
@app.post("/login/api-token")
def api_token(lab_session: str | None = Cookie(None)):
    """利用者が自分で管理 API を使うためのトークン。連携アプリには渡さない。"""
    user_id = oauth.signed_in_user(lab_session)
    return {"token": tokens.issue(user_id, tokens.PORTAL, directory.groups_of(user_id)), "expires_in": tokens.LIFETIME}


def allow(authorization: str | None, group: str) -> str:
    """管理 API の認可。必要なグループを持つ利用者の ID を返す。"""
    claims = tokens.read(authorization)
    if claims is None or claims["sub"] not in directory.USERS:
        raise HTTPException(401, "invalid_token")
    # 欠陥（層2）：トークンに入っているグループを使わず、利用者の全グループを引き直している
    groups = directory.groups_of(claims["sub"])
    if group not in groups:
        raise HTTPException(403, "forbidden")
    return claims["sub"]


@app.get("/api/profile")
def profile(authorization: str | None = Header(None)):
    user_id = allow(authorization, "signed_in")
    user = directory.USERS[user_id]
    return {"id": user_id, "name": user["name"], "email": user["email"]}


@app.get("/api/members")
def members(authorization: str | None = Header(None)):
    allow(authorization, "member_admin")
    return {"members": [{"id": k, "name": u["name"], "email": u["email"]} for k, u in directory.USERS.items()]}


@app.get("/api/notice")
def read_notice(authorization: str | None = Header(None)):
    allow(authorization, "notice_read")
    return dict(NOTICE)


@app.put("/api/notice")
def write_notice(body: NoticeIn, authorization: str | None = Header(None)):
    allow(authorization, "notice_write")
    NOTICE["text"] = body.text
    return dict(NOTICE)
