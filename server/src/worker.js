// SnapKit activation + update server - Cloudflare Worker entry point (free tier).
// Developed by Anis Ansari (anis.ansari1991@gmail.com). Deploy steps: server/README.md.
// Bindings (wrangler.toml): DB = D1 database (required), FILES = KV namespace (optional, hosts the setup file).
// Settings: MASTER_PUBKEY, UPDATE_PUBKEY, MAX_OTHER_PCS, CHECK_HOURS, GENUINE_SELF (vars); SERVER_PRIVKEY, ADMIN_TOKEN (secrets).
import { handle } from './core.js';
import { D1Store } from './stores.js';

export default {
  async fetch(request, env) {
    return handle(request, env, new D1Store(env.DB, env.FILES));
  },
};
