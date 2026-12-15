// SnapKit activation + update server - core logic (storage-agnostic).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Written from scratch. Runs on Cloudflare Workers (free tier) and,
// for the automated tests only, on Node 18+ (server/dev/local.mjs) with an in-memory store.
//
// Formats are the same as src/sk_lic.h (licence) and src/sk_online.h (online answers + update manifest):
//   licence text  "SK1-" + base32('L' | pack(153) | key(85))
//   answer token  "v=1;st=<ok|duplicate|blacklisted|invalid>;serial=N;board=<16 hex>;inst=<hex>;nonce=<hex>;t=<unix>;next=<s>;why=<text>"
//                 signed by the SERVER key: ECDSA P-256 over SHA-256("SNAPKIT-ONLINE-1" | token)  -> 64-byte r|s, hex
//   manifest      "SKUPD1\n" + key=value lines + "sig=<128 hex>\n", signed OFFLINE by Anis's UPDATE key over
//                 SHA-256("SNAPKIT-UPDATE-1" | every byte before the "sig=" line). The server only stores and serves it.
// Policy (Anis 2026-12-15): one key = one machine (motherboard). First online activation binds the serial to that board.
// The same board again (reinstall, Windows reinstall) is fine. Another board with the same serial = duplicate (refused);
// after MAX_OTHER_PCS different other boards the serial is blacklisted as leaked (every copy stops, also the first PC,
// until Anis unblocks it). A blacklisted serial is refused at activation, check and update.

const enc = new TextEncoder();

// ---------------------------------------------------------------- small helpers
export function hexToBytes(h) {
  if (typeof h !== 'string' || h.length % 2 || /[^0-9a-fA-F]/.test(h)) return null;
  const b = new Uint8Array(h.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(2 * i, 2), 16);
  return b;
}
export function bytesToHex(b) { return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(''); }
function b64url(b) {
  let s = ''; for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function concat(...parts) {
  const n = parts.reduce((a, p) => a + p.length, 0); const out = new Uint8Array(n); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Dec(s) {   // same rules as skc::base32Dec: ignores '-' and spaces, case-insensitive, 0->O 1->I 8->B
  let bits = 0, val = 0; const out = [];
  for (let c of s.toUpperCase()) {
    if (c === '-' || c === ' ' || c === '\t' || c === '\r' || c === '\n') continue;
    if (c === '0') c = 'O'; else if (c === '1') c = 'I'; else if (c === '8') c = 'B';
    const i = B32.indexOf(c); if (i < 0) return null;
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((val >> bits) & 0xff); }
  }
  return new Uint8Array(out);
}
const u32 = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
async function sha256(b) { return new Uint8Array(await crypto.subtle.digest('SHA-256', b)); }

// ---------------------------------------------------------------- keys (hex X|Y public, X|Y|d private - the sklicense file format)
export function parseKeyFile(text) {     // accepts the sklicense file ("SKLIC-P256-PRIVATE-V1" + 3 hex lines) or 192 hex chars
  const t = String(text || '').replace('SKLIC-P256-PRIVATE-V1', '').replace(/[^0-9a-fA-F]/g, '');
  return t.length === 192 ? t.toLowerCase() : null;
}
const keyCache = new Map();
async function importPub(hex) {
  if (keyCache.has('p' + hex)) return keyCache.get('p' + hex);
  const raw = hexToBytes(hex); if (!raw || raw.length !== 64) throw new Error('bad public key');
  const k = await crypto.subtle.importKey('raw', concat(new Uint8Array([4]), raw), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  keyCache.set('p' + hex, k); return k;
}
async function importPriv(hex) {
  if (keyCache.has('s' + hex)) return keyCache.get('s' + hex);
  const raw = hexToBytes(parseKeyFile(hex) || ''); if (!raw) throw new Error('SERVER_PRIVKEY is missing or not 96 bytes of hex (X|Y|d)');
  const jwk = { kty: 'EC', crv: 'P-256', x: b64url(raw.slice(0, 32)), y: b64url(raw.slice(32, 64)), d: b64url(raw.slice(64, 96)), ext: false };
  const k = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  keyCache.set('s' + hex, k); return k;
}
// SnapKit signs the SHA-256 digest of (domain | data); WebCrypto hashes the message itself -> same signature.
async function verifyMsg(pubHex, msg, sig) {
  if (!sig || sig.length !== 64) return false;
  try { return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importPub(pubHex), sig, msg); } catch { return false; }
}
async function signMsg(privHex, msg) {
  return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await importPriv(privHex), msg));
}

// ---------------------------------------------------------------- licence (master -> pack -> key), like licVerifyText() in the engine
export async function verifyLicence(text, masterPubHex, nowSec) {
  let s = String(text || '').replace(/[\s-]/g, '');
  if (/^SK1/i.test(s)) s = s.slice(3);
  const b = base32Dec(s);
  if (!b || b.length !== 239 || b[0] !== 0x4c) return { ok: false, why: 'not a SnapKit activation key' };
  const pack = b.slice(1, 154), key = b.slice(154, 239);
  if (pack[0] !== 1) return { ok: false, why: 'unknown credit pack version' };
  const p = { dist: u32(pack, 1), quota: u32(pack, 5), first: u32(pack, 9), last: u32(pack, 13), pub: pack.slice(25, 89), sig: pack.slice(89, 153) };
  const k = { serial: u32(key, 0), edition: key[4], features: u16(key, 5), expiry: u16(key, 7), board: bytesToHex(key.slice(9, 17)), disk: bytesToHex(key.slice(17, 21)), sig: key.slice(21, 85) };
  if (!(await verifyMsg(masterPubHex, concat(enc.encode('SNAPKIT-PACK-1'), pack.slice(0, 89)), p.sig))) return { ok: false, why: 'credit pack not signed by the SnapKit master key' };
  if (p.first > p.last || p.quota === 0 || p.last - p.first + 1 > p.quota) return { ok: false, why: 'invalid credit pack range' };
  const ph = await sha256(pack);
  if (!(await verifyMsg(bytesToHex(p.pub), concat(enc.encode('SNAPKIT-KEY-1'), ph, key.slice(0, 21)), k.sig))) return { ok: false, why: 'key signature wrong' };
  if (k.serial < p.first || k.serial > p.last) return { ok: false, why: 'serial outside the credit pack' };
  const DAY0 = 1767225600;
  if (k.expiry && Math.floor((nowSec - DAY0) / 86400) > k.expiry) return { ok: false, why: 'key expired' };
  return { ok: true, serial: k.serial, dist: p.dist, board: k.board, disk: k.disk, edition: k.edition, expiry: k.expiry };
}

// ---------------------------------------------------------------- signed answers
const clean = (v, max = 160) => String(v ?? '').replace(/[;=\r\n]/g, ' ').slice(0, max);
async function answer(env, f) {
  const token = ['v=1', 'st=' + f.st, 'serial=' + (f.serial || 0), 'board=' + clean(f.board, 16), 'inst=' + clean(f.inst, 64),
    'nonce=' + clean(f.nonce, 64), 't=' + Math.floor(Date.now() / 1000), 'next=' + (f.next || 0), 'why=' + clean(f.why)].join(';');
  const sig = await signMsg(env.SERVER_PRIVKEY, concat(enc.encode('SNAPKIT-ONLINE-1'), enc.encode(token)));
  return json({ token, sig: bytesToHex(sig) }, 200);
}
export function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra } });
}
const hexOk = (v, n) => typeof v === 'string' && v.length === n && /^[0-9a-f]+$/i.test(v);

// ---------------------------------------------------------------- one key = one machine
async function claim(env, store, body, kind) {
  const now = Math.floor(Date.now() / 1000);
  const board = String(body.board || '').toLowerCase(), inst = String(body.inst || '').toLowerCase(), nonce = String(body.nonce || '').toLowerCase();
  if (!hexOk(board, 16) || !hexOk(nonce, 32) || (inst && !hexOk(inst, 32))) return json({ error: 'bad request: board (16 hex), nonce (32 hex), inst (32 hex)' }, 400);
  const base = { board, inst, nonce, next: Math.max(3600, Number(env.CHECK_HOURS || 24) * 3600) };
  const lic = await verifyLicence(body.lic, env.MASTER_PUBKEY, now);
  if (!lic.ok) { await store.log(now, 0, kind + '-invalid', lic.why + ' board ' + board); return answer(env, { ...base, st: 'invalid', why: lic.why }); }
  const serial = lic.serial; base.serial = serial;
  let rec = await store.getKey(serial);
  if (!rec) {
    const fresh = { serial, dist: lic.dist, board, inst, keyBoard: lic.board, status: 'active', first: now, last: now, checks: 1, others: [], reason: '' };
    await store.insertKeyIfAbsent(serial, fresh);
    rec = await store.getKey(serial);
    if (rec && rec.board === board && rec.first === now) { await store.log(now, serial, 'activate', 'first activation, board ' + board + ' distributor ' + lic.dist); return answer(env, { ...base, st: 'ok', why: 'activated' }); }
  }
  if (rec.status === 'blacklisted') { await store.log(now, serial, kind + '-blacklisted', 'board ' + board); return answer(env, { ...base, st: 'blacklisted', why: rec.reason || 'key blocked' }); }
  if (!rec.board) {                                    // unbound (made by an admin call, or board reset by Anis): bind to this PC
    Object.assign(rec, { board, inst, keyBoard: lic.board, dist: lic.dist, first: rec.first || now, last: now, checks: (rec.checks || 0) + 1 });
    await store.putKey(serial, rec);
    await store.log(now, serial, 'activate', 'bound to board ' + board);
    return answer(env, { ...base, st: 'ok', why: 'activated' });
  }
  if (rec.board === board) {
    rec.last = now; rec.checks = (rec.checks || 0) + 1; if (inst) rec.inst = inst;
    await store.putKey(serial, rec);
    if (kind === 'activate') await store.log(now, serial, 'activate', 'same board again (reinstall)');
    return answer(env, { ...base, st: 'ok', why: kind === 'activate' ? 'activated' : 'confirmed' });
  }
  // another machine uses this serial: serial reuse / leaked key / cracked copy (the key itself is bound to a different board)
  rec.others = Array.isArray(rec.others) ? rec.others : [];
  if (!rec.others.includes(board)) rec.others.push(board);
  if (rec.others.length > 50) rec.others = rec.others.slice(-50);
  const max = Math.max(1, Number(env.MAX_OTHER_PCS || 2));
  const why = lic.board !== board ? 'key made for another PC used here (modified copy?)' : 'serial already activated on another PC';
  if (rec.others.length >= max) {
    rec.status = 'blacklisted'; rec.reason = 'leaked: used on ' + (rec.others.length + 1) + ' PCs';
    await store.putKey(serial, rec);
    await store.log(now, serial, 'blacklist-auto', rec.reason + ', last board ' + board);
    return answer(env, { ...base, st: 'blacklisted', why: rec.reason });
  }
  await store.putKey(serial, rec);
  await store.log(now, serial, kind + '-duplicate', why + ', board ' + board + ' (first PC ' + rec.board + ')');
  return answer(env, { ...base, st: 'duplicate', why });
}

// ---------------------------------------------------------------- update manifest (stored, served; signed offline by Anis)
export function manifestFields(text) {
  const out = {}; const lines = String(text || '').split('\n');
  if (lines[0].trim() !== 'SKUPD1') return null;
  for (const l of lines.slice(1)) { const i = l.indexOf('='); if (i > 0) out[l.slice(0, i).trim()] = l.slice(i + 1).replace(/\r$/, ''); }
  return out;
}
export async function manifestVerify(text, updatePubHex) {
  const i = text.lastIndexOf('\nsig=');
  if (i < 0) return false;
  const body = text.slice(0, i + 1), sig = hexToBytes(text.slice(i + 5).trim());
  return verifyMsg(updatePubHex, concat(enc.encode('SNAPKIT-UPDATE-1'), enc.encode(body)), sig);
}
async function updateInfo(env, store, url) {
  const now = Math.floor(Date.now() / 1000);
  const q = url.searchParams, serial = Number(q.get('serial') || 0), board = String(q.get('board') || '').toLowerCase(), self = String(q.get('self') || '').toLowerCase();
  const manifest = await store.getMeta('manifest');
  if (!manifest) return json({ ok: false, status: 'none', why: 'no update published yet' }, 404);
  if (serial) {
    const rec = await store.getKey(serial);
    if (rec && rec.status === 'blacklisted') { await store.log(now, serial, 'update-refused', 'blacklisted, board ' + board); return json({ ok: false, status: 'blacklisted', why: rec.reason || 'key blocked' }, 403); }
    if (rec && board && rec.board !== board) { await store.log(now, serial, 'update-refused', 'duplicate, board ' + board); return json({ ok: false, status: 'duplicate', why: 'key activated on another PC' }, 403); }
  }
  const genuine = String(env.GENUINE_SELF || '').toLowerCase().split(/[\s,]+/).filter(Boolean);
  if (genuine.length && !genuine.includes(self)) { await store.log(now, serial, 'update-refused', 'modified copy ' + self.slice(0, 16)); return json({ ok: false, status: 'modified', why: 'this SnapKit copy is not an original build' }, 403); }
  if (q.get('raw')) return new Response(manifest, { headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });   // SnapKit reads the plain text
  return json({ ok: true, manifest });
}

// ---------------------------------------------------------------- admin (Authorization: Bearer <ADMIN_TOKEN>)
async function admin(env, store, req, url) {
  const tok = String(req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.length < 16 || tok.length !== env.ADMIN_TOKEN.length) return json({ error: 'unauthorized' }, 401);
  let diff = 0; for (let i = 0; i < tok.length; i++) diff |= tok.charCodeAt(i) ^ env.ADMIN_TOKEN.charCodeAt(i);
  if (diff) return json({ error: 'unauthorized' }, 401);
  const now = Math.floor(Date.now() / 1000), p = url.pathname;
  let m;
  if (req.method === 'GET' && (m = p.match(/^\/v1\/admin\/key\/(\d+)$/))) { const r = await store.getKey(Number(m[1])); return r ? json(r) : json({ error: 'unknown serial' }, 404); }
  if (req.method === 'GET' && p === '/v1/admin/events') return json(await store.events(Number(url.searchParams.get('serial') || 0), Math.min(500, Number(url.searchParams.get('limit') || 100))));
  if (req.method === 'POST' && (p === '/v1/admin/blacklist' || p === '/v1/admin/unblock')) {
    const b = await req.json().catch(() => ({})); const serial = Number(b.serial || 0);
    if (!serial) return json({ error: 'serial needed' }, 400);
    let r = await store.getKey(serial);
    if (!r) { r = { serial, dist: 0, board: '', inst: '', keyBoard: '', status: 'active', first: 0, last: 0, checks: 0, others: [], reason: '' }; await store.insertKeyIfAbsent(serial, r); r = await store.getKey(serial); }
    if (p.endsWith('blacklist')) { r.status = 'blacklisted'; r.reason = clean(b.reason || 'blocked by SnapKit', 120); }
    else { r.status = 'active'; r.reason = ''; r.others = []; if (b.resetBoard) r.board = ''; }
    await store.putKey(serial, r);
    await store.log(now, serial, p.endsWith('blacklist') ? 'blacklist' : 'unblock', r.reason + (b.resetBoard ? ' (board reset)' : ''));
    return json({ ok: true, key: r });
  }
  if (req.method === 'POST' && p === '/v1/admin/manifest') {
    const text = await req.text();
    if (!manifestFields(text)) return json({ error: 'not a SKUPD1 manifest' }, 400);
    if (!(await manifestVerify(text, env.UPDATE_PUBKEY))) return json({ error: 'manifest signature does not match UPDATE_PUBKEY' }, 400);
    await store.setMeta('manifest', text);
    await store.log(now, 0, 'manifest', 'version ' + manifestFields(text).version);
    return json({ ok: true, version: manifestFields(text).version });
  }
  if (req.method === 'PUT' && (m = p.match(/^\/v1\/admin\/file\/([A-Za-z0-9._-]{1,80})$/))) {
    const buf = new Uint8Array(await req.arrayBuffer());
    if (!buf.length || buf.length > 25 * 1024 * 1024) return json({ error: 'file empty or over 25 MB (Workers KV limit)' }, 400);
    if (!(await store.putFile(m[1], buf))) return json({ error: 'no FILES (KV) binding - host the setup elsewhere and put its https URL in the manifest' }, 501);
    return json({ ok: true, name: m[1], size: buf.length, sha256: bytesToHex(await sha256(buf)) });
  }
  return json({ error: 'unknown admin call' }, 404);
}

// ---------------------------------------------------------------- configuration check (refuses the TEST keys from the repository)
const TEST_KEYS = ['1e495c36b5880ef14b6b8808c0de0bcbf2321f91c6e907c56609fba31be651b1364b7246d9406260d170b24da2497b2ce1942c36807ac24c08ffbbfb7937f464',
  '0a3459afed6751296e48a759b8328b3a7d81600583530ff205cc1dc3510e368e32bf7a293087a59f024ecc6e986fd503578fc52ad59f00f0ee9acd47ef98ccde'];
export function configProblems(env) {
  const out = [];
  if (!hexOk(String(env.MASTER_PUBKEY || ''), 128)) out.push('MASTER_PUBKEY (128 hex) missing');
  if (!hexOk(String(env.UPDATE_PUBKEY || ''), 128)) out.push('UPDATE_PUBKEY (128 hex) missing');
  if (!parseKeyFile(env.SERVER_PRIVKEY)) out.push('SERVER_PRIVKEY secret missing');
  if (!env.ADMIN_TOKEN || String(env.ADMIN_TOKEN).length < 16) out.push('ADMIN_TOKEN secret missing or shorter than 16 characters');
  if (!env.DB) out.push('D1 binding DB missing');
  if (env.ALLOW_TEST_KEYS !== '1' && (TEST_KEYS.includes(String(env.MASTER_PUBKEY).toLowerCase()) || TEST_KEYS.includes(String(env.UPDATE_PUBKEY).toLowerCase())))
    out.push('TEST keys from the repository are set - use your REAL public keys');
  return out;
}

// ---------------------------------------------------------------- router
export async function handle(req, env, store) {
  const url = new URL(req.url), p = url.pathname;
  try {
    if (p === '/' || p === '/v1/health') { const c = configProblems(env); return json({ ok: c.length === 0, service: 'snapkit-activation', by: 'Anis Ansari - anis.ansari1991@gmail.com', configured: c.length === 0, problems: c, time: Math.floor(Date.now() / 1000) }); }
    if (configProblems(env).length) return json({ error: 'server not configured', problems: configProblems(env) }, 503);
    if (req.method === 'POST' && (p === '/v1/activate' || p === '/v1/check')) {
      const len = Number(req.headers.get('content-length') || 0); if (len > 8192) return json({ error: 'too large' }, 413);
      const body = await req.json().catch(() => null); if (!body) return json({ error: 'bad json' }, 400);
      return await claim(env, store, body, p.endsWith('activate') ? 'activate' : 'check');
    }
    if (req.method === 'GET' && p === '/v1/update') return await updateInfo(env, store, url);
    let m;
    if (req.method === 'GET' && (m = p.match(/^\/v1\/download\/([A-Za-z0-9._-]{1,80})$/))) {
      const f = await store.getFile(m[1]);
      return f ? new Response(f, { headers: { 'content-type': 'application/octet-stream', 'content-length': String(f.length) } }) : json({ error: 'not found' }, 404);
    }
    if (p.startsWith('/v1/admin/')) return await admin(env, store, req, url);
    return json({ error: 'not found' }, 404);
  } catch (e) {
    return json({ error: 'server error', detail: String(e && e.message || e).slice(0, 200) }, 500);
  }
}
