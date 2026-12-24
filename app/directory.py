"""架空の利用者・グループ・ログイン状態。すべて教材用のダミー。"""
import hmac
import os

# signed_in：ログインした人の全員／tool_use：ツールサーバーを使える人
# notice_read・notice_write：お知らせの閲覧と書き換え／member_admin：利用者の名簿の閲覧
USERS = {
    "u-admin": {
        "name": "佐藤 花子",
        "email": "hanako.sato@example.invalid",
        "groups": ["signed_in", "tool_use", "notice_read", "notice_write", "member_admin"],
    },
    "u-member": {
        "name": "山田 太郎",
        "email": "taro.yamada@example.invalid",
        "groups": ["signed_in", "tool_use", "notice_read"],
    },
}


def load_sessions() -> dict:
    """ログイン済みの状態（Cookie lab_session の値）と利用者の対応。ログイン画面は省略している。"""
    sessions = {os.environ.get("LAB_ADMIN_SESSION", ""): "u-admin", os.environ.get("LAB_MEMBER_SESSION", ""): "u-member"}
    if len(sessions) != 2 or "" in sessions:
        raise RuntimeError("LAB_ADMIN_SESSION and LAB_MEMBER_SESSION must be set to two different values")
    return sessions


def user_of(sessions: dict, cookie: str | None) -> str | None:
    found = None
    for value, user_id in sessions.items():
        if hmac.compare_digest(value.encode("utf-8"), (cookie or "").encode("utf-8")):
            found = user_id
    return found


def groups_of(user_id: str) -> list:
    return list(USERS[user_id]["groups"])
