#!/usr/bin/env python3
"""Loopback helpers for scripts/console-demo.sh: a tiny app to tunnel and a mock identity provider.

usage: console-demo-mocks.py APP_PORT IDP_PORT

APP (APP_PORT):  /ok 200, /missing 404, /boom 500, /slow 200 after 150 ms, anything else 200.
IDP (IDP_PORT):  GET /user answers like GitHub's API for tokens of the form gho_<login>;
                 /login/oauth/authorize and /o/oauth2/v2/auth answer 200 so a browser that
                 follows the console's provider redirect lands somewhere harmless.
"""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D401 - silence per-request logging
        pass

    def reply(self, status, body, ctype="text/plain; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class App(Quiet):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/missing":
            self.reply(404, "not here")
        elif path == "/boom":
            self.reply(500, "boom")
        else:
            if path == "/slow":
                time.sleep(0.15)
            self.reply(200, "hello from the demo app " + path)

    do_POST = do_GET


class Idp(Quiet):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/user":
            token = (self.headers.get("Authorization") or "").split(" ")[-1]
            if token.startswith("gho_") and len(token) > 4:
                login = token[4:]
                body = json.dumps({"login": login, "id": 1000 + sum(login.encode())})
                self.reply(200, body, "application/json")
            else:
                self.reply(401, "{}", "application/json")
        elif path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        elif path in ("/login/oauth/authorize", "/o/oauth2/v2/auth"):
            self.reply(200, "<!doctype html><title>mock idp</title><p>mock identity provider</p>", "text/html")
        else:
            self.reply(404, "no")


def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()


if __name__ == "__main__":
    serve(App, int(sys.argv[1]))
    serve(Idp, int(sys.argv[2]))
    threading.Event().wait()
