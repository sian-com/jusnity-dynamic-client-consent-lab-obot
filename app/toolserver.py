"""架空のツールサーバー。連携アプリが、利用者の許可を得て使う先。"""
from fastapi import FastAPI, Header, HTTPException

import tokens

app = FastAPI(title="lab tool server", docs_url=None, redoc_url=None, openapi_url=None)

ITEMS = {
    "notes": {"u-admin": ["共有メモ：架空の棚卸しの段取り"], "u-member": ["共有メモ：架空の勉強会の準備"]},
    "ledger": {"u-admin": ["備品台帳：サンプル机 3台"], "u-member": ["備品台帳：サンプル椅子 1脚"]},
}


@app.get("/ready")
def ready():
    return {"status": "ok", "service": "jusnity-client-consent-lab", "component": "toolserver", "seed": "client-consent-v1"}


@app.get("/tools/{tool}/items")
def items(tool: str, authorization: str | None = Header(None)):
    if tool not in ITEMS:
        raise HTTPException(404, "not_found")
    claims = tokens.read(authorization)
    # ツールサーバーの側では、そのツール向けのトークンかどうかを確かめている
    if claims is None or claims.get("aud") != f"urn:lab:tools:{tool}":
        raise HTTPException(401, "invalid_token")
    if "tool_use" not in claims.get("groups", []):
        raise HTTPException(403, "forbidden")
    return {"tool": tool, "items": ITEMS[tool].get(claims["sub"], [])}
