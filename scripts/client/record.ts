/**
 * The identity record: the optional state backed up to the server (service
 * list, counters, rules, 2FA seeds, notes). The whole record is sealed with
 * remoteKey (AES-256-GCM); inside it, every secret field is sealed again with
 * its own key (secretKey(I, scope)), so secrets are only decrypted when used.
 */
import { gcm } from '@noble/ciphers/aes.js'
import { concatBytes, fromB64, fromUtf8, randomBytes, toB64, utf8 } from '../../core/bytes.ts'
import { secretKey } from './derive.ts'

const RECORD_AAD = utf8('app-v1:record')

function sealBytes(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array) {
  const iv = randomBytes(12)
  return toB64(concatBytes(iv, gcm(key, iv, aad).encrypt(plaintext)))
}

function openBytes(key: Uint8Array, sealed: string, aad: Uint8Array) {
  const bytes = fromB64(sealed)
  return gcm(key, bytes.subarray(0, 12), aad).decrypt(bytes.subarray(12))
}

/** A secret field: ciphertext only, decrypted on demand. */
export interface Sealed { $sealed: string }

export const isSealed = (value: unknown): value is Sealed =>
  typeof value === 'object' && value !== null && typeof (value as Sealed).$sealed === 'string'

export function sealSecret(I: Uint8Array, username: string, scope: string, value: string): Sealed {
  return { $sealed: sealBytes(secretKey(I, username, scope), utf8(value), utf8(scope)) }
}

/** Throws if the key or scope is wrong. */
export function openSecret(I: Uint8Array, username: string, scope: string, sealed: Sealed): string {
  return fromUtf8(openBytes(secretKey(I, username, scope), sealed.$sealed, utf8(scope)))
}

type Stamped = { updatedAt: number }

/**
 * The record. `items` is keyed by id and each item carries `updatedAt`;
 * `categories` (optional, absent in older records) works the same way.
 * `deleted` holds tombstones for both (id → deletion time) so deletions
 * merge too. Ids are random, so the two maps never collide.
 */
export interface AccountRecord<T extends Stamped, C extends Stamped = Stamped> {
  v: 1
  keyCheck: string
  items: Record<string, T>
  categories?: Record<string, C>
  deleted: Record<string, number>
}

export const emptyRecord = <T extends Stamped, C extends Stamped = Stamped>(keyCheck: string): AccountRecord<T, C> =>
  ({ v: 1, keyCheck, items: {}, categories: {}, deleted: {} })

export const sealRecord = (remoteKey: Uint8Array, record: AccountRecord<Stamped, Stamped>) =>
  sealBytes(remoteKey, utf8(JSON.stringify(record)), RECORD_AAD)

/** Throws if remoteKey is wrong (e.g. the master password changed). */
export const openRecord = <T extends Stamped, C extends Stamped = Stamped>(remoteKey: Uint8Array, ciphertext: string) =>
  JSON.parse(fromUtf8(openBytes(remoteKey, ciphertext, RECORD_AAD))) as AccountRecord<T, C>

/** Newest `updatedAt` wins per id; a tombstone at or after it drops the entry (and is cleared otherwise). */
function mergeMap<T extends Stamped>(a: Record<string, T>, b: Record<string, T>, deleted: Record<string, number>) {
  const out: Record<string, T> = {}
  for (const id of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const x = a[id]
    const y = b[id]
    const newest = !x ? y! : !y ? x : y.updatedAt > x.updatedAt ? y : x
    if ((deleted[id] ?? -1) >= newest.updatedAt) continue
    out[id] = newest
    delete deleted[id]
  }
  return out
}

/**
 * Merges two copies of the record, entry by entry: the newer `updatedAt`
 * wins, and a deletion wins over any edit made before it.
 */
export function mergeRecords<T extends Stamped, C extends Stamped = Stamped>(a: AccountRecord<T, C>, b: AccountRecord<T, C>): AccountRecord<T, C> {
  const deleted: Record<string, number> = { ...a.deleted }
  for (const [id, at] of Object.entries(b.deleted)) deleted[id] = Math.max(deleted[id] ?? 0, at)
  const items = mergeMap(a.items, b.items, deleted)
  const categories = mergeMap(a.categories ?? {}, b.categories ?? {}, deleted)
  return { v: 1, keyCheck: b.keyCheck, items, categories, deleted }
}
