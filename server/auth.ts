/**
 * Request authentication: every request is signed by the identity's Ed25519
 * key (see core/request.ts). No logins, sessions, usernames or verifiers.
 *
 * The pepper (env var, never in the database) keys two things:
 *  - identity ids: HMAC(pepper, publicKey), so the database alone can't be
 *    matched to public keys (or used to test master-password guesses);
 *  - at-rest encryption of every record, for the same reason.
 */
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto'
import { verifyRequest } from '../core/request.ts'
import type { RequestParts } from '../core/request.ts'
import { WINDOW_MS } from '../core/request.ts'

export class HttpError extends Error {
  readonly status: number
  readonly extra: Record<string, unknown>
  constructor(status: number, message: string, extra: Record<string, unknown> = {}) {
    super(message)
    this.status = status
    this.extra = extra
  }
}

/** Failed signatures per address, and new identities per address. */
const LIMITS = {
  failures: { max: 20, windowMs: 5 * 60_000 },
  creations: { max: 20, windowMs: 60 * 60_000 },
}

export type Auth = ReturnType<typeof createAuth>

export function createAuth(pepper: Buffer) {
  const atRestKey = Buffer.from(hkdfSync('sha256', pepper, Buffer.alloc(0), 'hashpass-server:at-rest', 32))
  const idKey = Buffer.from(hkdfSync('sha256', pepper, Buffer.alloc(0), 'hashpass-server:identity-id', 32))

  /* ---- replay protection: nonces seen within the signature window ---- */
  const seen = new Map<string, number>()
  function fresh(key: string) {
    const now = Date.now()
    if (seen.size > 50_000) for (const [k, expires] of seen) if (expires < now) seen.delete(k)
    if ((seen.get(key) ?? 0) > now) return false
    seen.set(key, now + 2 * WINDOW_MS)
    return true
  }

  /* ---- rate limits ---- */
  const buckets = new Map<string, number[]>()
  function hit(key: string, limit: { max: number, windowMs: number }, record: boolean) {
    const now = Date.now()
    const recent = (buckets.get(key) ?? []).filter(t => now - t < limit.windowMs)
    if (recent.length >= limit.max) {
      buckets.set(key, recent)
      throw new HttpError(429, 'Too many requests. Try again in a few minutes.')
    }
    if (record) recent.push(now)
    buckets.set(key, recent)
  }

  return {
    /** Verifies the signature and returns the identity's id. */
    authenticate(headers: Record<string, string | string[] | undefined>, parts: RequestParts, address: string): Buffer {
      hit(`fail:${address}`, LIMITS.failures, false)
      const flat = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, Array.isArray(v) ? v[0] : v]))
      const result = verifyRequest(flat, parts)
      if (!result.ok) {
        hit(`fail:${address}`, LIMITS.failures, true)
        if (result.reason === 'clock') throw new HttpError(401, 'Request timestamp is outside the allowed window.', { reason: 'clock' })
        throw new HttpError(401, 'Invalid request signature.', { reason: result.reason })
      }
      const id = createHmac('sha256', idKey).update(result.publicKey).digest()
      if (!fresh(`${id.toString('base64')}:${result.nonce}`)) throw new HttpError(401, 'Replayed request.', { reason: 'replay' })
      return id
    },

    /** Call before creating an identity. */
    allowCreate(address: string) {
      hit(`create:${address}`, LIMITS.creations, true)
    },

    seal(id: Buffer, ciphertext: string): Buffer {
      const iv = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', atRestKey, iv).setAAD(id)
      const body = Buffer.concat([cipher.update(ciphertext, 'utf8'), cipher.final()])
      return Buffer.concat([iv, body, cipher.getAuthTag()])
    },

    open(id: Buffer, sealed: Buffer): string {
      const decipher = createDecipheriv('aes-256-gcm', atRestKey, sealed.subarray(0, 12)).setAAD(id)
      decipher.setAuthTag(sealed.subarray(sealed.length - 16))
      return Buffer.concat([decipher.update(sealed.subarray(12, sealed.length - 16)), decipher.final()]).toString('utf8')
    },
  }
}
