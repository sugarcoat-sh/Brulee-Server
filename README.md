# Brulee API

Use Node 24. Run `npm ci`, then `npm run dev` for watch mode or `npm start` for a single process. The default listener is 0.0.0.0 on port 3000. Check `GET /v1/info` for protocol 2.

Set `BRULEE_PEPPER` to a persistent base64 secret of at least 32 random bytes. The existing Compose setting `HASHPASS_PEPPER` is accepted as a fallback. Keep the secret separate from database backups. Production mode requires a configured pepper. Development without one writes a local file in the data directory.

SQLite lives at `data/brulee.sqlite` by default. The Compose bind mount persists this directory. Set `DATA_DIR` to relocate it. The server starts with a fresh database. Protocol 2 retains the original signing headers and key derivation labels. Proxies must preserve the signed Host header. Only enable `TRUST_PROXY=1` behind a trusted proxy that controls forwarded headers.

Run `npm run typecheck` and `npm test`. The integration test uses a temporary database and a standalone copy of client derivation and encryption under `scripts/client`. The running API has no frontend dependency.

## Deployment and source control

For a standalone deployment, copy `.env.example` to `.env`, supply the pepper privately, and run `node --env-file=.env server/main.ts`. For a new database, generate the pepper once with a cryptographically secure random generator. Keep an independent, protected backup of that value. Reuse the original pepper when restoring a database.

Publish only tracked files from this repository. Keep local configuration, database files, backups and logs private. Use a dedicated data directory outside the checkout for production. The server refuses to open a database containing a legacy users table. Preserve the original database and select a separate directory for protocol 2.
