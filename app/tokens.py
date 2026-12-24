"""トークン（JWT、HS256）の発行と検証。portal と toolserver の両方が使う。"""
import os
import time
import uuid

import jwt

ISSUER = "https://portal.example.invalid"
PORTAL = "urn:lab:portal"  # 管理 API を指す audience
# 連携アプリがつなぐ先のツール。external_link は、つなぐと架空の外部サービスとも連携するもの
TOOLS = {
    "urn:lab:tools:notes": {"title": "共有メモ", "external_link": False},
    "urn:lab:tools:ledger": {"title": "備品台帳", "external_link": True},
}
LIFETIME = 600

KEY = os.environ.get("LAB_SIGNING_KEY", "")
if len(KEY) < 32:
    raise RuntimeError("LAB_SIGNING_KEY must be at least 32 characters")


def issue(user_id: str, audience: str, groups: list, client_id: str | None = None) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": user_id, "aud": audience, "groups": groups, "iat": now, "exp": now + LIFETIME, "jti": uuid.uuid4().hex}
    if client_id:
        claims["client_id"] = client_id
    return jwt.encode(claims, KEY, algorithm="HS256")


def read(authorization: str | None) -> dict | None:
    """Authorization ヘッダーのトークンを検証し、中身を返す。正しくなければ None。"""
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    try:
        # 欠陥（層3）：署名・発行者・期限は見るが、audience を見ていない。確かめるかどうかは呼び出し側まかせ
        return jwt.decode(
            token.strip(), KEY, algorithms=["HS256"], issuer=ISSUER,
            options={"require": ["iss", "sub", "exp"], "verify_aud": False},
        )
    except jwt.InvalidTokenError:
        return None
