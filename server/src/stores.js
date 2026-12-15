// SnapKit activation server - storage. Developed by Anis Ansari (anis.ansari1991@gmail.com).
// D1Store: Cloudflare D1 (free tier: 5 GB, 100k row writes / day) for keys, events and the update manifest,
//          plus an optional Workers KV namespace (FILES) to host the setup file itself (25 MB per file).
// MemStore: in memory, used only by server/dev/local.mjs for the automated tests (CI never talks to Cloudflare).

export class D1Store {
  constructor(db, files) { this.db = db; this.files = files || null; }
  async getKey(serial) {
    const r = await this.db.prepare('SELECT data FROM keys WHERE serial = ?1').bind(serial).first();
    return r ? JSON.parse(r.data) : null;
  }
  async insertKeyIfAbsent(serial, rec) {
    await this.db.prepare('INSERT OR IGNORE INTO keys (serial, data, updated) VALUES (?1, ?2, ?3)').bind(serial, JSON.stringify(rec), Math.floor(Date.now() / 1000)).run();
  }
  async putKey(serial, rec) {
    await this.db.prepare('INSERT INTO keys (serial, data, updated) VALUES (?1, ?2, ?3) ON CONFLICT(serial) DO UPDATE SET data = excluded.data, updated = excluded.updated')
      .bind(serial, JSON.stringify(rec), Math.floor(Date.now() / 1000)).run();
  }
  async log(t, serial, kind, info) {
    await this.db.prepare('INSERT INTO events (t, serial, kind, info) VALUES (?1, ?2, ?3, ?4)').bind(t, serial, kind, String(info).slice(0, 300)).run();
  }
  async events(serial, limit) {
    const q = serial ? this.db.prepare('SELECT t, serial, kind, info FROM events WHERE serial = ?1 ORDER BY id DESC LIMIT ?2').bind(serial, limit)
                     : this.db.prepare('SELECT t, serial, kind, info FROM events ORDER BY id DESC LIMIT ?1').bind(limit);
    return (await q.all()).results || [];
  }
  async getMeta(k) { const r = await this.db.prepare('SELECT v FROM meta WHERE k = ?1').bind(k).first(); return r ? r.v : null; }
  async setMeta(k, v) { await this.db.prepare('INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, v).run(); }
  async getFile(name) { if (!this.files) return null; const b = await this.files.get('file:' + name, 'arrayBuffer'); return b ? new Uint8Array(b) : null; }
  async putFile(name, buf) { if (!this.files) return false; await this.files.put('file:' + name, buf); return true; }
}

export class MemStore {
  constructor() { this.keys = new Map(); this.ev = []; this.meta = new Map(); this.files = new Map(); }
  async getKey(serial) { const r = this.keys.get(serial); return r ? JSON.parse(r) : null; }
  async insertKeyIfAbsent(serial, rec) { if (!this.keys.has(serial)) this.keys.set(serial, JSON.stringify(rec)); }
  async putKey(serial, rec) { this.keys.set(serial, JSON.stringify(rec)); }
  async log(t, serial, kind, info) { this.ev.push({ t, serial, kind, info: String(info).slice(0, 300) }); if (this.ev.length > 5000) this.ev.shift(); }
  async events(serial, limit) { return this.ev.filter((e) => !serial || e.serial === serial).slice(-limit).reverse(); }
  async getMeta(k) { return this.meta.has(k) ? this.meta.get(k) : null; }
  async setMeta(k, v) { this.meta.set(k, v); }
  async getFile(name) { return this.files.get(name) || null; }
  async putFile(name, buf) { this.files.set(name, buf); return true; }
}
