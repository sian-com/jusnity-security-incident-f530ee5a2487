"""教材用の模擬メッセージ配信サービス（外部の配信サービスの代わり）。

チャネルの認証情報（channel_token）を持つ者は、そのチャネルの友だち（ブロックしていない人）の
プロフィール（利用者ID・表示名・プロフィール画像・ステータスメッセージ・言語設定）を取得できる。
電話番号・メールアドレス・トーク内容は、この模擬サービスには存在しない。
実在する配信サービスの API を再現したものではない。
"""
import hmac
import json
import pathlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CHANNELS_PATH = pathlib.Path("/srv/platform/channels.json")
SERVICE_ID = "jusnity-msg-platform-mock"


def load_channels() -> list[dict]:
    return json.loads(CHANNELS_PATH.read_text(encoding="utf-8"))["channels"]


class Handler(BaseHTTPRequestHandler):
    server_version = "LabPlatform/1.0"
    sys_version = ""

    def _send(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # 認証情報をログに出さない
        return

    def _channel(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        presented = auth[len("Bearer "):].strip()
        for ch in load_channels():
            expected = ch.get("channel_token") or ""
            if presented and expected and hmac.compare_digest(presented, expected):
                return ch
        return None

    def do_GET(self):
        if self.path == "/ready":
            self._send(200, {"service": SERVICE_ID, "channels": len(load_channels())})
            return
        if self.path == "/v1/followers":
            ch = self._channel()
            if ch is None:
                self._send(401, {"detail": "invalid_channel_token"})
                return
            followers = [
                {k: f[k] for k in ("user_id", "display_name", "picture_url", "status_message", "language") if k in f}
                for f in ch.get("followers", [])
                if not f.get("blocked")
            ]
            self._send(200, {"channel_id": ch["channel_id"], "followers": followers})
            return
        self._send(404, {"detail": "not_found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
