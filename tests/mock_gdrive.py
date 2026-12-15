# Local mock of Google OAuth 2.0 + Google Drive v3 for the SnapKit CI tests (no real Google account, no internet).
# Developed by Anis Ansari - anis.ansari1991@gmail.com
# usage: mock_gdrive.py <port> <dir> <client_id> <client_secret>
#   GET  /o/oauth2/v2/auth        consent page stand-in: records the PKCE challenge, 302 -> redirect_uri?code=..&state=..
#   POST /token                   authorization_code (checks client, redirect_uri, PKCE S256), refresh_token, device_code
#   POST /device/code             device flow (first poll: authorization_pending, then tokens)
#   POST /revoke                  revokes the refresh token
#   GET/POST/DELETE /drive/v3/files[/<id>]      list (q: 'X' in parents / name=.. folder), metadata, alt=media (Range), create, delete
#   POST /upload/drive/v3/files?uploadType=resumable   -> Location with upload_id; PUT chunks (Content-Range) -> 308 / 200
# Faults (<dir>/faults.json, read on every request): {"fail503":[n,..]} n-th data PUT answers 503; {"short":[n]} n-th data PUT
# keeps only half (256 KiB aligned); {"expire_access":1} the next API call finds its access token expired (401 once -> refresh);
# {"cut_download":N,"cut_times":K} the first K media downloads send only N bytes (resume with Range).
# <dir>/stats.json: counters; <dir>/files/<id>.bin: stored content (a test may change bytes to test tamper detection).
import base64, hashlib, json, os, sys, threading, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, d, CID, CSEC = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
os.makedirs(os.path.join(d, 'files'), exist_ok=True)
L = threading.Lock()
S = {'auth': {}, 'access': set(), 'refresh': set(), 'files': {}, 'sessions': {}, 'n': 0, 'dev_polls': 0,
     'stats': {'puts': 0, 'put_bytes': 0, 'status_queries': 0, 'sessions': 0, 'token_refresh': 0, 'code_exchanges': 0, 'downloads': 0, 'range_downloads': 0, 'deletes': 0, 'revoked': 0, 'r401': 0}}
def nid(p):
    S['n'] += 1; return '%s%06d' % (p, S['n'])
def faults():
    try: return json.load(open(os.path.join(d, 'faults.json'), encoding='utf-8-sig'))
    except Exception: return {}
def save():
    json.dump(S['stats'], open(os.path.join(d, 'stats.json'), 'w'))
    meta = {k: {x: v[x] for x in v if x != 'data'} for k, v in S['files'].items()}
    json.dump(meta, open(os.path.join(d, 'meta.json'), 'w'), indent=1)
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def send(self, code, obj=None, headers=None, raw=None):
        b = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b'')
        self.send_response(code)
        for k, v in (headers or {}).items(): self.send_header(k, v)
        if raw is None and obj is not None: self.send_header('Content-Type', 'application/json; charset=UTF-8')
        self.send_header('Content-Length', str(len(b))); self.end_headers()
        if b and self.command != 'HEAD': self.wfile.write(b)
    def body(self):
        n = int(self.headers.get('Content-Length', 0) or 0); return self.rfile.read(n) if n else b''
    def form(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.body().decode()).items()}
    def authed(self):
        a = self.headers.get('Authorization', '')
        ok = a.startswith('Bearer ') and a[7:] in S['access']
        if ok and faults().get('expire_access') and not S.get('expired_once'):   # the next API call: access token expired (once)
            S['expired_once'] = True; S['access'].discard(a[7:]); ok = False
        if not ok: S['stats']['r401'] += 1; self.send(401, {'error': {'code': 401, 'message': 'Invalid Credentials'}})
        return ok
    def fileobj(self, f):
        return {'id': f['id'], 'name': f['name'], 'mimeType': f['mimeType'], 'size': str(f['size']), 'appProperties': f.get('appProperties', {}), 'trashed': False, 'parents': f.get('parents', [])}
    def do_GET(self):
        with L: self.get(); save()
    def do_POST(self):
        with L: self.post(); save()
    def do_PUT(self):
        with L: self.put(); save()
    def do_DELETE(self):
        with L:
            u = urllib.parse.urlparse(self.path)
            if not self.authed(): return
            fid = u.path.split('/')[-1]
            if fid not in S['files']: return self.send(404, {'error': {'code': 404, 'message': 'File not found'}})
            del S['files'][fid]; S['stats']['deletes'] += 1
            try: os.remove(os.path.join(d, 'files', fid + '.bin'))
            except Exception: pass
            self.send(204); save()
    def get(self):
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == '/o/oauth2/v2/auth':
            if q.get('client_id') != CID: return self.send(400, raw=b'invalid_client')
            code = nid('code-')
            S['auth'][code] = {'challenge': q.get('code_challenge'), 'method': q.get('code_challenge_method'), 'redirect': q.get('redirect_uri'), 'scope': q.get('scope')}
            loc = q['redirect_uri'] + '/?' + urllib.parse.urlencode({'code': code, 'state': q.get('state', ''), 'scope': q.get('scope', '')})
            return self.send(302, headers={'Location': loc})
        if not u.path.startswith('/drive/v3/files'): return self.send(404, {'error': 'not found'})
        if not self.authed(): return
        parts = u.path.split('/')
        if len(parts) == 4:   # list
            qs = q.get('q', ''); out = []
            for f in S['files'].values():
                if f.get('trashed'): continue
                if ' in parents' in qs:
                    par = qs.split("'")[1]
                    if par in f.get('parents', []): out.append(f)
                elif 'name=' in qs:
                    nm = qs.split("name='")[1].split("'")[0]
                    if f['name'] == nm and f['mimeType'] == 'application/vnd.google-apps.folder': out.append(f)
            out.sort(key=lambda f: f['id'])
            ps = int(q.get('pageSize', '100')); start = int(q.get('pageToken', '0') or 0)
            res = {'files': [self.fileobj(f) for f in out[start:start + ps]]}
            if start + ps < len(out): res['nextPageToken'] = str(start + ps)
            return self.send(200, res)
        fid = parts[4]
        f = S['files'].get(fid)
        if not f: return self.send(404, {'error': {'code': 404, 'message': 'File not found: ' + fid}})
        if q.get('alt') == 'media':
            fn = os.path.join(d, 'files', fid + '.bin'); size = os.path.getsize(fn)
            S['stats']['downloads'] += 1
            rg = self.headers.get('Range'); a = 0
            if rg and rg.startswith('bytes='): a = int(rg[6:].split('-')[0] or 0)
            if a >= size and size: return self.send(416, {'error': 'range'})
            if a: S['stats']['range_downloads'] += 1
            fl = faults(); n = size - a
            if fl.get('cut_download') and S.setdefault('cuts', 0) < int(fl.get('cut_times', 3)):   # first downloads stop early (a cut line)
                S['cuts'] += 1; n = min(n, int(fl['cut_download']))
            with open(fn, 'rb') as f: f.seek(a); part = f.read(n)
            if rg: return self.send(206, raw=part, headers={'Content-Range': 'bytes %d-%d/%d' % (a, a + len(part) - 1, size), 'Content-Type': 'application/octet-stream'})
            return self.send(200, raw=part, headers={'Content-Type': 'application/octet-stream'})
        return self.send(200, self.fileobj(f))
    def post(self):
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == '/token':
            f = self.form(); gt = f.get('grant_type')
            if f.get('client_id') != CID: return self.send(401, {'error': 'invalid_client'})
            if gt == 'authorization_code':
                a = S['auth'].pop(f.get('code'), None)
                if not a or f.get('client_secret') != CSEC or f.get('redirect_uri') != a['redirect']: return self.send(400, {'error': 'invalid_grant'})
                ch = base64.urlsafe_b64encode(hashlib.sha256(f.get('code_verifier', '').encode()).digest()).decode().rstrip('=')
                if a['method'] != 'S256' or ch != a['challenge']: return self.send(400, {'error': 'invalid_grant', 'error_description': 'PKCE verification failed'})
                S['stats']['code_exchanges'] += 1
            elif gt == 'refresh_token':
                if f.get('refresh_token') not in S['refresh']: return self.send(400, {'error': 'invalid_grant', 'error_description': 'Token has been expired or revoked.'})
                S['stats']['token_refresh'] += 1
                at = nid('at-'); S['access'].add(at)
                return self.send(200, {'access_token': at, 'expires_in': 3599, 'token_type': 'Bearer', 'scope': 'https://www.googleapis.com/auth/drive.file'})
            elif gt == 'urn:ietf:params:oauth:grant-type:device_code':
                if f.get('device_code') != 'dev-code-1' or f.get('client_secret') != CSEC: return self.send(400, {'error': 'invalid_grant'})
                S['dev_polls'] += 1
                if S['dev_polls'] < 2: return self.send(428, {'error': 'authorization_pending', 'error_description': 'Precondition Required'})
            else: return self.send(400, {'error': 'unsupported_grant_type'})
            at, rt = nid('at-'), nid('rt-'); S['access'].add(at); S['refresh'].add(rt)
            return self.send(200, {'access_token': at, 'refresh_token': rt, 'expires_in': 3599, 'token_type': 'Bearer', 'scope': 'https://www.googleapis.com/auth/drive.file'})
        if u.path == '/device/code':
            f = self.form()
            if f.get('client_id') != CID: return self.send(401, {'error': 'invalid_client'})
            return self.send(200, {'device_code': 'dev-code-1', 'user_code': 'SKMO-CK01', 'verification_url': 'https://www.google.com/device', 'expires_in': 600, 'interval': 1})
        if u.path == '/revoke':
            f = self.form(); t = f.get('token') or q.get('token')
            if t in S['refresh']: S['refresh'].discard(t); S['access'].clear(); S['stats']['revoked'] += 1; return self.send(200, {})
            return self.send(400, {'error': 'invalid_token'})
        if u.path == '/drive/v3/files':
            if not self.authed(): return
            m = json.loads(self.body() or b'{}'); fid = nid('fold-')
            S['files'][fid] = {'id': fid, 'name': m.get('name'), 'mimeType': m.get('mimeType', 'application/octet-stream'), 'size': 0, 'parents': m.get('parents', [])}
            open(os.path.join(d, 'files', fid + '.bin'), 'wb').close()
            return self.send(200, {'id': fid})
        if u.path == '/upload/drive/v3/files' and q.get('uploadType') == 'resumable':
            if not self.authed(): return
            m = json.loads(self.body() or b'{}')
            total = int(self.headers.get('X-Upload-Content-Length', '-1'))
            for p in m.get('parents', []):
                if p not in S['files']: return self.send(404, {'error': {'code': 404, 'message': 'File not found: ' + p}})
            ap = m.get('appProperties', {})
            for k, v in ap.items():
                if len(k.encode()) + len(str(v).encode()) > 124: return self.send(400, {'error': {'code': 400, 'message': 'appProperties too long: ' + k}})
            sid = nid('sess-'); S['sessions'][sid] = {'meta': m, 'total': total, 'data': bytearray()}; S['stats']['sessions'] += 1
            return self.send(200, {}, headers={'Location': 'http://127.0.0.1:%d/upload/drive/v3/files?uploadType=resumable&upload_id=%s' % (port, sid)})
        return self.send(404, {'error': 'not found'})
    def put(self):
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        s = S['sessions'].get(q.get('upload_id', ''))
        data = self.body()
        if not s: return self.send(404, {'error': {'code': 404, 'message': 'upload session not found'}})
        cr = self.headers.get('Content-Range', '')
        have = len(s['data'])
        def incomplete():
            return self.send(308, headers=({'Range': 'bytes=0-%d' % (len(s['data']) - 1)} if s['data'] else {}))
        def finish():
            m = s['meta']; fid = nid('file-')
            open(os.path.join(d, 'files', fid + '.bin'), 'wb').write(bytes(s['data']))
            S['files'][fid] = {'id': fid, 'name': m.get('name'), 'mimeType': 'application/octet-stream', 'size': len(s['data']), 'parents': m.get('parents', []), 'appProperties': m.get('appProperties', {})}
            s['done'] = fid; s['size'] = len(s['data']); s['data'] = bytearray()   # free the memory
            return self.send(200, {'id': fid, 'name': m.get('name'), 'size': str(s['size'])})
        if cr.startswith('bytes */'):
            S['stats']['status_queries'] += 1
            if s.get('done'): return self.send(200, {'id': s['done'], 'size': str(s['size'])})
            return incomplete()
        try:
            rng, tot = cr[6:].split('/'); a, b = [int(x) for x in rng.split('-')]; tot = int(tot)
        except Exception: return self.send(400, {'error': 'bad Content-Range ' + cr})
        if s.get('done'): return self.send(200, {'id': s['done'], 'size': str(s['size'])})
        if tot != s['total'] or b - a + 1 != len(data): return self.send(400, {'error': 'size mismatch'})
        S['stats']['puts'] += 1; S['stats']['put_bytes'] += len(data); n = S['stats']['puts']
        fl = faults()
        if n in fl.get('fail503', []): return self.send(503, {'error': {'code': 503, 'message': 'Backend Error'}})
        if a != have: return self.send(400, {'error': 'wrong offset %d, have %d' % (a, have)})
        if n in fl.get('short', []) and len(data) > 512 * 1024: data = data[:(len(data) // 2) // (256 * 1024) * (256 * 1024)]
        s['data'] += data
        if len(s['data']) == s['total']: return finish()
        return incomplete()
ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
