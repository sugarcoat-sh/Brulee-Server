/**
 * HTTP API (protocol 2). Every route but /v1/info is signed (core/request.ts).
 *
 *   GET    /v1/info       { name, version, protocol, time }
 *   GET    /v1/record     → { revision, ciphertext | null }   (revision 0: no record yet)
 *   PUT    /v1/record     { baseRevision, ciphertext } → { revision }
 *                          | 409 { revision, ciphertext }      (the first write creates the identity)
 *   DELETE /v1/identity   deletes the identity and its record
 *
 * Every response carries X-Hashpass-Time so clients can correct their clock.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { createServer } from 'node:http'
import type { Auth } from './auth.ts'
import { HttpError } from './auth.ts'
import type { Db } from './db.ts'

const MAX_BODY = 2 * 1024 * 1024

interface Options {
  info: { name: string, version: string, protocol: number }
  db: Db
  auth: Auth
  /** Behind a reverse proxy: trust X-Forwarded-For / X-Forwarded-Host. */
  trustProxy: boolean
  log: (...args: unknown[]) => void
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > MAX_BODY) {
        reject(new HttpError(413, 'Body too large'))
        req.destroy()
      }
      else chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', reject)
  })
}

function parseJson(body: Buffer): unknown {
  try {
    return JSON.parse(body.toString('utf8'))
  }
  catch {
    throw new HttpError(400, 'Invalid JSON')
  }
}

function send(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, {
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, PUT, DELETE, OPTIONS',
    'access-control-allow-headers': 'content-type, x-hashpass-key, x-hashpass-timestamp, x-hashpass-nonce, x-hashpass-signature',
    'access-control-expose-headers': 'x-hashpass-time',
    'x-hashpass-time': String(Date.now()),
    'cache-control': 'no-store',
  })
  res.end(body === null ? undefined : JSON.stringify(body))
}

const first = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value)?.split(',')[0]?.trim()

export function createHttpServer({ info, db, auth, trustProxy, log }: Options) {
  async function route(req: IncomingMessage, res: ServerResponse) {
    const path = req.url ?? '/'
    const { pathname } = new URL(path, 'http://localhost')
    const address = (trustProxy && first(req.headers['x-forwarded-for'])) || req.socket.remoteAddress || 'unknown'
    const host = (trustProxy && first(req.headers['x-forwarded-host'])) || req.headers.host || ''
    const route = `${req.method} ${pathname}`

    if (req.method === 'OPTIONS') return send(res, 204, null)
    if (route === 'GET /v1/info' || route === 'GET /') return send(res, 200, { ...info, time: Date.now() })
    if (!['GET /v1/record', 'PUT /v1/record', 'DELETE /v1/identity'].includes(route)) throw new HttpError(404, 'Not found')

    const body = await readBody(req)
    const id = auth.authenticate(req.headers, { method: req.method!, host, path, body }, address)

    if (route === 'GET /v1/record') {
      const record = db.getRecord(id)
      return send(res, 200, { revision: record?.revision ?? 0, ciphertext: record ? auth.open(id, record.ciphertext) : null })
    }
    if (route === 'PUT /v1/record') {
      const { baseRevision, ciphertext } = (parseJson(body) ?? {}) as { baseRevision?: unknown, ciphertext?: unknown }
      if (!Number.isInteger(baseRevision) || typeof ciphertext !== 'string' || !ciphertext) throw new HttpError(400, 'Malformed request')
      if (baseRevision === 0 && !db.hasIdentity(id)) auth.allowCreate(address)
      const revision = db.putRecord(id, baseRevision as number, auth.seal(id, ciphertext))
      if (revision === null) {
        const current = db.getRecord(id)
        return send(res, 409, { error: 'Revision conflict', revision: current?.revision ?? 0, ciphertext: current ? auth.open(id, current.ciphertext) : null })
      }
      return send(res, 200, { revision })
    }
    // DELETE /v1/identity
    db.deleteIdentity(id)
    return send(res, 204, null)
  }

  return createServer((req, res) => {
    route(req, res).catch((error) => {
      if (error instanceof HttpError) return send(res, error.status, { error: error.message, serverTime: Date.now(), ...error.extra })
      log('request failed', req.method, req.url, error)
      send(res, 500, { error: 'Internal error' })
    })
  })
}
