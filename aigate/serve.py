"""The review page as a small local website: only this computer can reach it, and only with the secret link."""
import hmac
import json
import secrets
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from aigate.passport import VERDICTS, human_state, save_review
from aigate.report import load_pieces, page

MAX_BODY = 20_000


def make_server(repo, port=0):
    """Returns (server, url). Other websites and other users cannot act on it without the token in the url."""
    token = secrets.token_urlsafe(24)
    shown = {}

    class Handler(BaseHTTPRequestHandler):
        def allowed(self, given):
            # The Host check stops a website that points its own domain name at this computer.
            return (self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
                    and hmac.compare_digest((given or "").encode(), token.encode()))

        def reply(self, status, body, kind="application/json"):
            self.send_response(status)
            for k, v in {"Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(body)),
                         "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                         "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            if url.path != "/" or not self.allowed(parse_qs(url.query).get("t", [""])[0]):
                return self.reply(403, b"Open the link that aigate printed in your terminal.", "text/plain")
            try:
                pieces = load_pieces(repo)
            except RuntimeError as e:
                return self.reply(500, str(e).encode(), "text/plain")
            shown.update({(p["passport"], p["code_hash"]): p for p in pieces})
            self.reply(200, page(repo, pieces, token).encode(), "text/html")

        def do_POST(self):
            if self.path != "/review" or not self.allowed(self.headers.get("X-Token")):
                return self.reply(403, b'{"error": "not allowed"}')
            try:
                size = int(self.headers.get("Content-Length") or 0)
                if not 0 < size <= MAX_BODY:
                    raise ValueError
                body = json.loads(self.rfile.read(size))
                # Only code that this page has shown can be reviewed, in exactly the version it showed.
                piece = shown[body["passport"], body["code_hash"]]
                verdict, note = body["verdict"], str(body.get("note") or "").strip()
                if verdict not in VERDICTS or (verdict == "issue" and not note):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                return self.reply(400, b'{"error": "bad request"}')
            review = save_review(repo, piece, verdict, note)
            piece["reviews"].append(review)
            self.reply(200, json.dumps({"review": review, "human": human_state(piece, piece["reviews"])}).encode())

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, f"http://127.0.0.1:{server.server_port}/?t={token}"


def serve(repo):
    load_pieces(repo)  # fail here, in the terminal, if this is not a git repository
    server, url = make_server(repo)
    print(f"Review page: {url}\nReload it after new commits. Press Ctrl+C here to stop.")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped. Reviews are saved in .ai-trace/reviews and go in with your next commit.")
    finally:
        server.server_close()
