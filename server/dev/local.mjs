// Local test server for SnapKit online activation + update (CI only, never deployed).
// Developed by Anis Ansari (anis.ansari1991@gmail.com).
// Runs the SAME core.js as the Cloudflare Worker on Node 18+, with an in-memory store instead of D1/KV.
//   node server/dev/local.mjs <port> <master-pub-hex> <server-private-key-file> <update-pub-hex> <admin-token> [maxOtherPcs]
// Prints "LISTENING <port>" when ready. Ctrl+C / kill to stop (all state is lost - on purpose).
import http from 'node:http';
import fs from 'node:fs';
import { handle } from '../src/core.js';
import { MemStore } from '../src/stores.js';

if (!globalThis.crypto || !globalThis.crypto.subtle) globalThis.crypto = (await import('node:crypto')).webcrypto;
const [port, master, privFile, upd, admin, maxOther] = process.argv.slice(2);
const env = {
  MASTER_PUBKEY: master, SERVER_PRIVKEY: fs.readFileSync(privFile, 'utf8'), UPDATE_PUBKEY: upd, ADMIN_TOKEN: admin,
  MAX_OTHER_PCS: maxOther || '2', CHECK_HOURS: '24', GENUINE_SELF: process.env.SK_GENUINE_SELF || '',
  ALLOW_TEST_KEYS: '1', DB: 'memory',   // tests only: the TEST keys are allowed here, never on Cloudflare
};
const store = new MemStore();
http.createServer(async (req, res) => {
  const chunks = []; for await (const c of req) chunks.push(c);
  const body = Buffer.concat(chunks);
  const headers = new Headers(); for (const [k, v] of Object.entries(req.headers)) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  const request = new Request('http://127.0.0.1:' + port + req.url, { method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : body });
  const r = await handle(request, env, store);
  const out = Buffer.from(await r.arrayBuffer());
  const h = {}; r.headers.forEach((v, k) => { h[k] = v; }); h['content-length'] = String(out.length);
  res.writeHead(r.status, h); res.end(out);
  process.stdout.write(`${req.method} ${req.url} -> ${r.status}\n`);
}).listen(Number(port), '127.0.0.1', () => process.stdout.write('LISTENING ' + port + '\n'));
