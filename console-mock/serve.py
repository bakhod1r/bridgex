#!/usr/bin/env python3
"""Serve the console mock at /admin (like the real console will be). Usage: python3 console-mock/serve.py [port]"""
import http.server, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=ROOT, **k)

    def translate_path(self, path):
        p = path.split('?', 1)[0].split('#', 1)[0]
        if p in ('/admin', '/admin/'):
            path = '/console-mock/index.html'
        return super().translate_path(path)

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()

if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5180
    print(f'console mock: http://127.0.0.1:{port}/admin')
    http.server.ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
