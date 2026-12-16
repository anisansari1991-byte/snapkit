# SnapKit activation + update server

Developed by Anis Ansari - anis.ansari1991@gmail.com

A small Cloudflare Worker (free plan) that SnapKit 0.7 talks to for **online activation** (one key = one PC, leaked
keys detected and blacklisted) and **automatic updates** (signed manifest). There is **no website** here on purpose;
a web page can be added later. Nothing in SnapKit depends on this server: without it (or without internet) SnapKit
keeps using offline activation and simply tries again later.

Not deployed yet. Everything below is free: Cloudflare free plan (Workers 100,000 requests/day, D1 database 5 GB,
KV 1 GB), no card needed.

## What it does

| Call | What |
|---|---|
| `GET /v1/health` | `configured: true` when every key / secret / database is set (lists the problems otherwise) |
| `POST /v1/activate` | first online activation: checks the key (master -> credit pack -> key signatures, serial range, expiry), binds the serial to the PC's motherboard id. Same PC again = ok (reinstall). Another PC = **duplicate** (refused). After `MAX_OTHER_PCS` other PCs = **blacklisted** (leaked key: every copy stops, also the first PC, until you unblock it) |
| `POST /v1/check` | the daily light check of an activated SnapKit (same rules; confirms offline activations) |
| `GET /v1/update` | the latest update manifest; refused (403) for a blacklisted key, a key used on another PC, or (optional) a non-original build |
| `GET /v1/download/<name>` | the setup file, when you host it here (KV) |
| `/v1/admin/...` | your tools, need `Authorization: Bearer <ADMIN_TOKEN>`: see a key, blacklist, unblock, events, publish an update |

Every answer to SnapKit is signed with the **SERVER key** (ECDSA P-256) and carries SnapKit's random nonce, so a fake
server or a replayed old answer is ignored by SnapKit. Update manifests are signed **offline on your PC** with the
**UPDATE key**; the server only stores them, so even someone with your Cloudflare password cannot push a fake update.
Licence keys themselves are still made only with your master key (the server holds only PUBLIC keys + the SERVER key).

## One-time setup (about 20 minutes)

You need: a free Cloudflare account, Node.js LTS (free, nodejs.org) on your PC, and `sklicense.exe` (built by
`build.sh`, vendor tool - never give it to customers).

### 1. Make the keys (on your own PC, offline, once)

```
sklicense genkey C:\SnapKitKeys\server-private.txt     (signs the server's answers - goes to Cloudflare as a secret)
sklicense genkey C:\SnapKitKeys\update-private.txt     (signs updates - NEVER leaves your PC)
sklicense pub    C:\SnapKitKeys\server-private.txt     -> SERVER public key (128 hex)
sklicense pub    C:\SnapKitKeys\update-private.txt     -> UPDATE public key (128 hex)
sklicense pub    <your licence master private key>     -> MASTER public key (128 hex)
```
Keep `C:\SnapKitKeys` off GitHub and off shared folders (an encrypted USB stick + a second copy is best).
Never put a private key or PFX in git.

### 2. Cloudflare account

1. Go to https://dash.cloudflare.com/sign-up, sign up with your email (free plan), confirm the email.
2. In the dashboard open **Workers & Pages** once and choose your free `*.workers.dev` subdomain
   (for example `anis-snapkit`). Your server address will be `https://snapkit-activation.<subdomain>.workers.dev`.
3. Turn on 2-step verification for the Cloudflare account (My Profile -> Authentication).

### 3. Create the database and storage, set keys

In a terminal, inside this `server` folder:
```
npx wrangler login                                   (opens the browser, allow access)
npx wrangler d1 create snapkit-activation            -> copy database_id into wrangler.toml
npx wrangler d1 execute snapkit-activation --remote --file=schema.sql
npx wrangler kv namespace create FILES               -> copy id into wrangler.toml (or delete the [[kv_namespaces]] block)
```
Edit `wrangler.toml`: put the MASTER and UPDATE **public** keys into `MASTER_PUBKEY` / `UPDATE_PUBKEY`.
Then the two secrets (they are never stored in the repository):
```
npx wrangler secret put SERVER_PRIVKEY       (paste the whole content of server-private.txt)
npx wrangler secret put ADMIN_TOKEN          (paste a long random password, 32+ characters; keep it in your password manager)
```

### 4. Deploy

```
npx wrangler deploy
```
Open `https://snapkit-activation.<subdomain>.workers.dev/v1/health` - it must show `"configured":true`.

### 5. Build SnapKit for release with the server

```
SK_LICENSE_PUBKEY=<master public> SK_ONLINE_PUBKEY=<server public> SK_UPDATE_PUBKEY=<update public> \
SK_ONLINE_URL=https://snapkit-activation.<subdomain>.workers.dev  SK_RESET_PUBKEY=<reset public> ./build.sh release
```
Or put the five `NAME=value` lines in a file OUTSIDE the repo and run `SK_RELEASE_KEYS_FILE=/path/to/file ./build.sh release`.
A release build stops (nothing compiled) if any of the four public keys is missing, is a TEST key, is used twice or is not
128 hex characters (sec fix 4 / audit H4). A plain `./build.sh` is a TEST build and says "TEST BUILD" - never ship it.
(For a test PC the address can also be set later with `snapkit online server <url>`.)

## Publishing an update

1. Build the new version (raise the version number) -> `out\SnapKitSetup.exe`.
2. Make the signed manifest on your PC (UPDATE key stays on your PC):
   ```
   sklicense manifest --key C:\SnapKitKeys\update-private.txt --version 0.7.1 --url /v1/download/SnapKitSetup-0.7.1.exe ^
       --file out\SnapKitSetup.exe --notes-en-file notes-en.txt --notes-ar-file notes-ar.txt --out manifest.txt
   ```
   (`--url` can also be a full `https://...` address if you host the setup somewhere else; `--min 0.7` = oldest version allowed to update.)
3. Upload the setup and the manifest:
   ```
   curl -X PUT  -H "Authorization: Bearer <ADMIN_TOKEN>" --data-binary @out\SnapKitSetup.exe https://<server>/v1/admin/file/SnapKitSetup-0.7.1.exe
   curl -X POST -H "Authorization: Bearer <ADMIN_TOKEN>" --data-binary @manifest.txt        https://<server>/v1/admin/manifest
   ```
   The server refuses a manifest that is not signed with your UPDATE key.
SnapKit PCs pick it up at their daily light check (automatic updates are on by default; customers can switch them off
in SnapKit -> Updates). SnapKit downloads the file, checks size + SHA-256 against the signed manifest and runs
`SnapKitSetup.exe /update`, which replaces only the program files (snapshots, settings and licence are not touched).

## Admin calls

```
curl -H "Authorization: Bearer <ADMIN_TOKEN>" https://<server>/v1/admin/key/1234             (one key: PC, status, other PCs)
curl -H "Authorization: Bearer <ADMIN_TOKEN>" "https://<server>/v1/admin/events?serial=1234"  (history)
curl -X POST -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" -d "{\"serial\":1234,\"reason\":\"refund\"}" https://<server>/v1/admin/blacklist
curl -X POST -H "Authorization: Bearer <ADMIN_TOKEN>" -H "Content-Type: application/json" -d "{\"serial\":1234}" https://<server>/v1/admin/unblock
curl -X POST ... -d "{\"serial\":1234,\"resetBoard\":true}" https://<server>/v1/admin/unblock     (customer changed motherboard: next PC to activate gets the key)
```

## Tests

CI never talks to Cloudflare. `tests/t07_online.ps1` runs this same `src/core.js` with Node and an in-memory store
(`dev/local.mjs`, test keys only) and checks activation, duplicate, leak blacklist, unblock, offline fallback, fake
server, update manifest, hash mismatch, cracked copy and a real `/update` install.

## Limits / honest notes

- A PC that never goes online keeps its offline activation (by design, offline is the fallback). Online checks make
  key sharing visible and stoppable; they cannot stop a fully patched (cracked) exe that never calls the server.
- Block markers on a PC can be deleted by hand; the next daily check sets them again.
- Free plan limits: 100,000 requests/day (one check per PC per day -> fine for many thousands of PCs), D1 100,000 row
  writes/day.
