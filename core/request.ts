/**
 * Signed requests. There are no logins or sessions: every request carries the
 * identity's public key and an Ed25519 signature over the method, host, path,
 * a timestamp, a nonce and the body's hash. The server keeps no username and
 * no password verifier — only (a pepper-keyed hash of) the public key.
 *
 *   message = "app-v1:request\n" + METHOD + "\n" + host + path + "\n"
 *           + timestamp + "\n" + nonce + "\n" + base64(sha256(body))
 *
 * The host is signed so a request can't be replayed against another server.
 * The server rejects timestamps outside ±WINDOW_MS and nonces it has seen.
 */
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { fromB64url, randomBytes, toB64, toB64url, utf8 } from './bytes.ts'

export const WINDOW_MS = 5 * 60_000

export const HEADERS = {
  key: 'x-hashpass-key',
  timestamp: 'x-hashpass-timestamp',
  nonce: 'x-hashpass-nonce',
  signature: 'x-hashpass-signature',
} as const

export interface RequestParts {
  method: string
  /** Host as the client addressed it, e.g. "sync.example.com" or "localhost:8787". */
  host: string
  /** Path plus query string. */
  path: string
  body: Uint8Array
}

export function requestMessage(parts: RequestParts, timestamp: string, nonce: string): Uint8Array {
  return utf8([
    'app-v1:request',
    parts.method.toUpperCase(),
    parts.host.toLowerCase() + parts.path,
    timestamp,
    nonce,
    toB64(sha256(parts.body)),
  ].join('\n'))
}

/** Headers for one request. `now` is the server-corrected clock. */
export function signRequest(keys: { publicKey: Uint8Array, secretKey: Uint8Array }, parts: RequestParts, now = Date.now()): Record<string, string> {
  const timestamp = String(Math.round(now))
  const nonce = toB64url(randomBytes(16))
  return {
    [HEADERS.key]: toB64url(keys.publicKey),
    [HEADERS.timestamp]: timestamp,
    [HEADERS.nonce]: nonce,
    [HEADERS.signature]: toB64url(ed25519.sign(requestMessage(parts, timestamp, nonce), keys.secretKey)),
  }
}

export type VerifyResult =
  | { ok: true, publicKey: Uint8Array, nonce: string, timestamp: number }
  | { ok: false, reason: 'missing' | 'malformed' | 'clock' | 'signature' }

/** Checks headers and signature. Replay (nonce reuse) is the caller's job. */
export function verifyRequest(headers: Record<string, string | undefined>, parts: RequestParts, now = Date.now()): VerifyResult {
  const key = headers[HEADERS.key]
  const timestamp = headers[HEADERS.timestamp]
  const nonce = headers[HEADERS.nonce]
  const signature = headers[HEADERS.signature]
  if (!key || !timestamp || !nonce || !signature) return { ok: false, reason: 'missing' }
  if (!/^\d{1,16}$/.test(timestamp) || !/^[\w-]{16,64}$/.test(nonce)) return { ok: false, reason: 'malformed' }
  if (Math.abs(now - Number(timestamp)) > WINDOW_MS) return { ok: false, reason: 'clock' }
  let publicKey: Uint8Array
  let sig: Uint8Array
  try {
    publicKey = fromB64url(key)
    sig = fromB64url(signature)
  }
  catch {
    return { ok: false, reason: 'malformed' }
  }
  if (publicKey.length !== 32 || sig.length !== 64) return { ok: false, reason: 'malformed' }
  let valid = false
  try {
    valid = ed25519.verify(sig, requestMessage(parts, timestamp, nonce), publicKey)
  }
  catch {
    valid = false
  }
  return valid ? { ok: true, publicKey, nonce, timestamp: Number(timestamp) } : { ok: false, reason: 'signature' }
}
