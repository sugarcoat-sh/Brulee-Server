/**
 * Brulee backup server.
 *
 *   BRULEE_PEPPER=<32+ random bytes, base64> npm start
 *
 * Environment:
 *   BRULEE_PEPPER  required in production. Keep it out of the database and
 *                    its backups (env var or KMS). It keys identity ids and the
 *                    at-rest encryption: losing it loses every stored record
 *                    (clients re-upload from their local copies).
 *   PORT             default 3000
 *   HOST             default 0.0.0.0
 *   DATA_DIR         where brulee.sqlite lives (default ./data)
 *   SERVER_NAME      shown in the app's connection test
 *   TRUST_PROXY      "1" behind a reverse proxy: rate-limit by X-Forwarded-For and
 *                    check signatures against X-Forwarded-Host
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { join, resolve } from 'node:path'
import { createAuth } from './auth.ts'
import { openDb } from './db.ts'
import { createHttpServer } from './http.ts'

const VERSION = '0.3.0'
const env = process.env
const port = Number(env.PORT ?? 3000)
const host = env.HOST ?? '0.0.0.0'
const dataDir = resolve(env.DATA_DIR ?? 'data')
const log = (...args: unknown[]) => console.log(new Date().toISOString(), ...args)

mkdirSync(dataDir, { recursive: true })

function loadPepper(): Buffer {
  const encoded = env.BRULEE_PEPPER ?? env.HASHPASS_PEPPER
  if (encoded) {
    const pepper = Buffer.from(encoded, 'base64')
    if (pepper.length < 32) throw new Error('BRULEE_PEPPER must be at least 32 bytes (base64)')
    return pepper
  }
  if (env.NODE_ENV === 'production') throw new Error('BRULEE_PEPPER is required in production')
  // Development only: a pepper file beside the database defeats its purpose.
  const file = join(dataDir, 'dev-pepper')
  if (!existsSync(file)) writeFileSync(file, randomBytes(32).toString('base64'), { mode: 0o600 })
  log(`⚠ BRULEE_PEPPER not set; using a development pepper from ${file}`)
  return Buffer.from(readFileSync(file, 'utf8'), 'base64')
}

const auth = createAuth(loadPepper())
const db = openDb(join(dataDir, 'brulee.sqlite'))
const info = { name: env.SERVER_NAME ?? 'Brulee server', version: VERSION, protocol: 2 }
const http = createHttpServer({ info, db, auth, trustProxy: env.TRUST_PROXY === '1', log })

http.listen(port, host, () => log(`Brulee server ${VERSION} · ${info.name} · http://${host}:${port} · ${join(dataDir, 'brulee.sqlite')}`))

const shutdown = () => {
  http.close()
  db.raw.close()
  process.exit(0)
}
process.on('SIGINT', shutdown)
process.on('SIGTERM', shutdown)
