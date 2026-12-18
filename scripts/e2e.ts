/**
 * End-to-end test of the sync server (protocol 2: signed requests), using the
 * real client derivation, signing and record encryption.
 *
 *   npm test
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'
import { randomBytes, toB64, toHex, utf8 } from '../core/bytes.ts'
import type { IdentityKeypair } from './client/derive.ts'
import { deriveI, identityKeypair, keyCheck, remoteKey } from './client/derive.ts'
import type { AccountRecord } from './client/record.ts'
import { emptyRecord, mergeRecords, openRecord, openSecret, sealRecord, sealSecret } from './client/record.ts'
import { HEADERS, signRequest } from '../core/request.ts'

const port = 18_000 + Math.floor(Math.random() * 1000)
const host = `127.0.0.1:${port}`
const base = `http://${host}`
const dataDir = mkdtempSync(join(tmpdir(), 'brulee-e2e-'))
const server = spawn(process.execPath, ['server/main.ts'], {
  env: { ...process.env, HOST: '127.0.0.1', PORT: String(port), DATA_DIR: dataDir, BRULEE_PEPPER: toB64(randomBytes(32)) },
  stdio: ['ignore', 'pipe', 'inherit'],
})
server.stdout.on('data', (d: Buffer) => process.env.VERBOSE && process.stdout.write(`[server] ${d}`))

const step = (name: string) => console.log(`✓ ${name}`)

interface Call { method: string, path: string, body?: unknown, keys?: IdentityKeypair, headers?: Record<string, string>, now?: number }

async function call<T = Record<string, unknown>>({ method, path, body, keys, headers = {}, now }: Call) {
  const bytes = body === undefined ? new Uint8Array(0) : utf8(JSON.stringify(body))
  const all: Record<string, string> = { ...headers }
  if (body !== undefined) all['content-type'] = 'application/json'
  if (keys) Object.assign(all, signRequest(keys, { method, host, path, body: bytes }, now), headers)
  const res = await fetch(base + path, { method, headers: all, body: body === undefined ? undefined : bytes })
  const text = await res.text()
  return { status: res.status, json: (text ? JSON.parse(text) : null) as T, headers: res.headers, sent: all }
}

type Item = { id: string, name: string, updatedAt: number, secret?: { $sealed: string } }

async function main() {
  for (let i = 0; ; i++) {
    try {
      await fetch(`${base}/v1/info`)
      break
    }
    catch {
      if (i > 50) throw new Error('server did not start')
      await new Promise(r => setTimeout(r, 100))
    }
  }
  const info = await call<{ protocol: number, time: number }>({ method: 'GET', path: '/v1/info' })
  assert.equal(info.json.protocol, 2)
  assert.ok(Math.abs(info.json.time - Date.now()) < 5000)
  step('server up (protocol 2, reports its clock)')

  const I = await deriveI(toB64(randomBytes(32)))
  const otp = toHex(randomBytes(16))
  const alice = identityKeypair(I, 'alice')
  const work = identityKeypair(I, 'work') // same master, different username
  const rk = remoteKey(I, 'alice')

  // Unknown identity: empty, and reading doesn't create it.
  const empty = await call({ method: 'GET', path: '/v1/record', keys: alice })
  assert.deepEqual(empty.json, { revision: 0, ciphertext: null })
  step('unknown identity reads as empty')

  // Unsigned, tampered and expired requests are refused.
  assert.equal((await call({ method: 'GET', path: '/v1/record' })).status, 401)
  const tampered = await call({ method: 'PUT', path: '/v1/record', body: { baseRevision: 0, ciphertext: 'x' }, keys: alice, headers: { [HEADERS.signature]: signRequest(alice, { method: 'PUT', host, path: '/v1/record', body: utf8('{}') })[HEADERS.signature]! } })
  assert.equal(tampered.status, 401)
  const stale = await call<{ reason: string, serverTime: number }>({ method: 'GET', path: '/v1/record', keys: alice, now: Date.now() - 10 * 60_000 })
  assert.equal(stale.status, 401)
  assert.equal(stale.json.reason, 'clock')
  assert.ok(stale.json.serverTime)
  const otherHost = signRequest(alice, { method: 'GET', host: 'evil.example.com', path: '/v1/record', body: new Uint8Array(0) })
  assert.equal((await call({ method: 'GET', path: '/v1/record', headers: otherHost })).status, 401)
  step('unsigned, tampered, expired and other-host requests refused')

  // Replay: the exact same signed request twice.
  const once = await call({ method: 'GET', path: '/v1/record', keys: alice })
  assert.equal(once.status, 200)
  const replay = await call<{ reason: string }>({ method: 'GET', path: '/v1/record', headers: once.sent })
  assert.equal(replay.status, 401)
  assert.equal(replay.json.reason, 'replay')
  step('replayed request refused')

  // Device A creates the identity with its first write.
  const recordA: AccountRecord<Item> = emptyRecord(keyCheck(I, 'alice'))
  recordA.items.svc1 = { id: 'svc1', name: 'GitHub', updatedAt: 1, secret: sealSecret(I, 'alice', 'svc1/otp', otp) }
  const put1 = await call<{ revision: number }>({ method: 'PUT', path: '/v1/record', body: { baseRevision: 0, ciphertext: sealRecord(rk, recordA) }, keys: alice })
  assert.equal(put1.status, 200)
  assert.equal(put1.json.revision, 1)
  step('first write creates the identity')

  // The database holds no username, no public key and no client ciphertext.
  const db = new Database(join(dataDir, 'brulee.sqlite'), { readonly: true })
  const rows = db.prepare('SELECT * FROM identity_records').all() as { id: Buffer, ciphertext: Buffer }[]
  const ids = db.prepare('SELECT id FROM identities').all() as { id: Buffer }[]
  assert.equal(ids.length, 1)
  const dump = JSON.stringify(rows.map(r => [toHex(r.id), r.ciphertext.toString('base64')]))
  assert.ok(!dump.includes(toHex(alice.publicKey)), 'public key not stored')
  assert.ok(!dump.includes(sealRecord(rk, recordA).slice(0, 24)), 'client ciphertext re-encrypted at rest')
  const tables = (db.prepare(`SELECT name FROM sqlite_master WHERE type = 'table'`).all() as { name: string }[]).map(t => t.name)
  assert.ok(!tables.some(t => /user|session/.test(t)), 'no user or session tables')
  db.close()
  step('database stores only peppered ids and at-rest-encrypted records')

  // Device B (same identity) writes on revision 1; device A, still on 0, conflicts.
  const got = await call<{ revision: number, ciphertext: string }>({ method: 'GET', path: '/v1/record', keys: alice })
  const recordB = openRecord<Item>(rk, got.json.ciphertext)
  recordB.items.svc2 = { id: 'svc2', name: 'Google', updatedAt: 2 }
  assert.equal((await call({ method: 'PUT', path: '/v1/record', body: { baseRevision: 1, ciphertext: sealRecord(rk, recordB) }, keys: alice })).status, 200)
  recordA.items.svc3 = { id: 'svc3', name: 'AWS', updatedAt: 3 }
  const conflict = await call<{ revision: number, ciphertext: string }>({ method: 'PUT', path: '/v1/record', body: { baseRevision: 1, ciphertext: sealRecord(rk, recordA) }, keys: alice })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.json.revision, 2)
  const merged = mergeRecords(recordA, openRecord<Item>(rk, conflict.json.ciphertext))
  const retry = await call<{ revision: number }>({ method: 'PUT', path: '/v1/record', body: { baseRevision: 2, ciphertext: sealRecord(rk, merged) }, keys: alice })
  assert.equal(retry.json.revision, 3)
  step('stale write refused with 409; merged and retried')

  const final = openRecord<Item>(rk, (await call<{ ciphertext: string }>({ method: 'GET', path: '/v1/record', keys: alice })).json.ciphertext)
  assert.deepEqual(Object.keys(final.items).sort(), ['svc1', 'svc2', 'svc3'])
  assert.equal(openSecret(I, 'alice', 'svc1/otp', final.items.svc1!.secret!), otp)
  assert.throws(() => openSecret(I, 'work', 'svc1/otp', final.items.svc1!.secret!), 'secret keys are scoped by username')
  assert.throws(() => openRecord(remoteKey(I, 'work'), sealRecord(rk, final)), 'record keys are scoped by username')
  step('both devices merged; keys isolated per identity')

  // Same master, other username: a separate, empty identity.
  assert.deepEqual((await call({ method: 'GET', path: '/v1/record', keys: work })).json, { revision: 0, ciphertext: null })
  step('identities with the same master are separate on the server')

  // Deleting the identity removes its record.
  assert.equal((await call({ method: 'DELETE', path: '/v1/identity', keys: alice })).status, 204)
  assert.deepEqual((await call({ method: 'GET', path: '/v1/record', keys: alice })).json, { revision: 0, ciphertext: null })
  step('identity deletion removes the record')

  // Bad signatures are rate-limited per address.
  let limited = false
  for (let i = 0; i < 25 && !limited; i++) limited = (await call({ method: 'GET', path: '/v1/record', headers: { [HEADERS.key]: 'x', [HEADERS.timestamp]: '1', [HEADERS.nonce]: 'n'.repeat(16), [HEADERS.signature]: 'x' } })).status === 429
  assert.ok(limited)
  step('bad signatures are rate-limited')

  console.log('\nAll end-to-end checks passed.')
}

main()
  .catch((error) => {
    console.error(error)
    process.exitCode = 1
  })
  .finally(() => {
    server.kill()
    rmSync(dataDir, { recursive: true, force: true })
  })
