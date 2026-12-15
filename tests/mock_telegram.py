# Local mock of the Telegram Bot API for the SnapKit CI tests (no real token, no internet).
# Developed by Anis Ansari - anis.ansari1991@gmail.com
#   POST /bot<token>/sendMessage  -> appends the JSON body to <dir>/sent.jsonl
#   GET  /bot<token>/getUpdates   -> serves <dir>/updates.json (a JSON list of updates) with update_id >= offset
# Only the token given on the command line is accepted (anything else answers 401, like Telegram).
import json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
port, token, d = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = json.dumps(obj).encode(); self.send_response(code); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def ok_token(self):
        parts = self.path.split('/')
        return len(parts) > 2 and parts[1] == 'bot' + token
    def do_POST(self):
        if not self.ok_token(): return self.reply(401, {'ok': False, 'description': 'Unauthorized'})
        body = self.rfile.read(int(self.headers.get('Content-Length', 0))).decode('utf-8')
        with open(os.path.join(d, 'sent.jsonl'), 'a', encoding='utf-8') as f: f.write(body.replace('\n', ' ') + '\n')
        self.reply(200, {'ok': True, 'result': {'message_id': 1}})
    def do_GET(self):
        if not self.ok_token(): return self.reply(401, {'ok': False, 'description': 'Unauthorized'})
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query); off = int(q.get('offset', ['0'])[0])
        try: ups = json.load(open(os.path.join(d, 'updates.json'), encoding='utf-8-sig'))
        except Exception: ups = []
        self.reply(200, {'ok': True, 'result': [u for u in ups if u['update_id'] >= off]})
HTTPServer(('127.0.0.1', port), H).serve_forever()
