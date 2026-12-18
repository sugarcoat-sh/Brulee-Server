/**
 * The derivation core. Every output here must be byte-identical on every
 * platform; core/vectors.ts pins them and `npm run test:vectors` checks them.
 *
 * There is exactly one slow step, I = Argon2id(master). Everything else is
 * HKDF or HMAC over I (or, for the local cache, over the passkey PRF output).
 *
 * ⚠ NOT FROZEN YET. The salt, labels, Argon2 parameters, norm() and the preset
 * rules are still open decisions (see the design doc). Changing any of them
 * changes every password, so once v1 ships they may only change under a new
 * version tag.
 */
import { argon2id } from 'hash-wasm'
import { ed25519 } from '@noble/curves/ed25519.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { toB64, toHex, utf8 } from '../../core/bytes.ts'

export const VERSION = 'v1'

/**
 * Argon2id parameters for I. The design says salt = "app-v1", but Argon2
 * (RFC 9106) requires at least 8 bytes of salt and every conforming library
 * rejects shorter ones, so the salt is "app-v1:argon2id". Global salt by
 * decision: passwords depend on master + service only, never the username.
 */
export const ARGON2 = {
  salt: 'app-v1:argon2id',
  memoryKiB: 64 * 1024,
  iterations: 3,
  parallelism: 1,
  length: 32,
} as const

/** HKDF salts are written explicitly in every call (rule 6). */
const NO_SALT = new Uint8Array(0)

/** The slow step. Run it in a worker (src/lib/kdf.ts), never on the UI thread. */
export async function deriveI(masterPassword: string, params: Pick<typeof ARGON2, 'memoryKiB' | 'iterations'> = ARGON2): Promise<Uint8Array> {
  return argon2id({
    password: utf8(masterPassword),
    salt: utf8(ARGON2.salt),
    memorySize: params.memoryKiB,
    iterations: params.iterations,
    parallelism: ARGON2.parallelism,
    hashLength: ARGON2.length,
    outputType: 'binary',
  })
}

/** Usernames are case- and whitespace-insensitive. */
export const normUsername = (username: string) => username.trim().toLowerCase()

/*
 * Identity keys. An identity is (username, master). Its passwords come from I
 * alone (master + service), but everything that belongs to the identity —
 * its server key, its record key, its secret keys — is scoped by username too,
 * so two identities sharing a master still have isolated keys.
 */

const identityInfo = (label: string, username: string) => utf8(`app-v1:${label}:${normUsername(username)}`)

export interface IdentityKeypair {
  /** Ed25519 public key: the identity's only name on the server. */
  publicKey: Uint8Array
  /** Ed25519 secret key (seed). Signs every request; never leaves the device. */
  secretKey: Uint8Array
}

/** The server identity. The server never sees the username or anything secret. */
export function identityKeypair(I: Uint8Array, username: string): IdentityKeypair {
  const secretKey = hkdf(sha256, I, NO_SALT, identityInfo('identity', username), 32)
  return { publicKey: ed25519.getPublicKey(secretKey), secretKey }
}

/** Encrypts the identity's record (what the server stores). */
export const remoteKey = (I: Uint8Array, username: string) => hkdf(sha256, I, NO_SALT, identityInfo('remote', username), 32)

/** Detects a stale local copy (the identity's master or username changed). */
export const keyCheck = (I: Uint8Array, username: string) => toB64(hmac(sha256, I, identityInfo('key-check', username)))

/**
 * Typo check shown next to the master password: 4 symbols × 8 colours (24
 * bits), keyed from I so a glimpse of it doesn't give a cheap offline test.
 * Depends on the master only, like the passwords it guards.
 */
export function fingerprint(I: Uint8Array): { glyph: number, hue: number }[] {
  const bytes = hmac(sha256, I, utf8('app-v1:fingerprint'))
  return Array.from({ length: 4 }, (_, i) => ({ glyph: bytes[i]! & 7, hue: (bytes[i]! >> 3) & 7 }))
}

/**
 * One key per stored secret (a 2FA seed, a note), so each is sealed
 * separately inside the already-encrypted record.
 */
export const secretKey = (I: Uint8Array, username: string, scope: string) =>
  hkdf(sha256, I, NO_SALT, utf8(`app-v1:secret:${normUsername(username)}:${scope}`), 32)

/** Key for the local device cache, from the passkey's PRF output. */
export const localKey = (prfOutput: Uint8Array, hkdfSalt: Uint8Array) =>
  hkdf(sha256, prfOutput, hkdfSalt, utf8('app-v1:local'), 32)

/* ------------------------------------------------------------------ */
/* Service passwords (v1)                                              */
/* ------------------------------------------------------------------ */

/** Lowercase + trim. Registrable-domain handling is an open decision. */
export const norm = (serviceName: string) => serviceName.trim().toLowerCase()

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const SYMBOLS = '!#$%&*+-=?@^_'

const CLASSES = {
  upper: /[A-Z]/,
  lower: /[a-z]/,
  digit: /[0-9]/,
  symbol: /[^A-Za-z0-9]/,
}

/**
 * Presets map the derived bytes to a site's format. Deliberately few, so a
 * logged-out user only has to remember "which preset, which length, which
 * counter" — and the defaults need none of them.
 */
export const PRESETS = {
  base58: {
    label: 'Letters & numbers',
    alphabet: BASE58,
    require: ['upper', 'lower', 'digit'],
    lengths: [16, 20, 24, 32],
    defaultLength: 20,
  },
  symbols: {
    label: 'With symbols',
    alphabet: BASE58 + SYMBOLS,
    require: ['upper', 'lower', 'digit', 'symbol'],
    lengths: [16, 20, 24, 32],
    defaultLength: 20,
  },
  pin: {
    label: 'PIN',
    alphabet: '0123456789',
    require: [],
    lengths: [4, 6, 8],
    defaultLength: 6,
  },
} as const satisfies Record<string, { label: string, alphabet: string, require: (keyof typeof CLASSES)[], lengths: readonly number[], defaultLength: number }>

export type Preset = keyof typeof PRESETS

export interface PasswordRule {
  preset: Preset
  length: number
  /** Rotation counter, starts at 1. Not secret. */
  counter: number
}

export const DEFAULT_RULE: PasswordRule = { preset: 'base58', length: PRESETS.base58.defaultLength, counter: 1 }

/** The per-service secret every v1 password is drawn from. */
export const serviceSeed = (I: Uint8Array, serviceName: string, counter: number) =>
  hmac(sha256, I, utf8(`app-v1:service:${norm(serviceName)}:${counter}`))

/**
 * v1 password. Characters are drawn from an HKDF stream by rejection
 * sampling, so every character is uniform over the preset's alphabet. A
 * candidate missing a required character class is discarded and the next
 * attempt is drawn, which keeps the result uniform over all valid passwords.
 */
export function servicePassword(I: Uint8Array, serviceName: string, rule: PasswordRule = DEFAULT_RULE): string {
  const preset = PRESETS[rule.preset]
  if (!preset) throw new Error(`Unknown preset ${rule.preset}`)
  if (!(preset.lengths as readonly number[]).includes(rule.length)) throw new Error(`Length ${rule.length} isn't offered by ${rule.preset}`)
  if (!Number.isInteger(rule.counter) || rule.counter < 1) throw new Error('Counter must be a positive integer')

  const seed = serviceSeed(I, serviceName, rule.counter)
  const n = preset.alphabet.length
  const limit = 256 - (256 % n)
  for (let attempt = 0; attempt < 1000; attempt++) {
    const stream = hkdf(sha256, seed, NO_SALT, utf8(`app-v1:charset:${rule.preset}:${rule.length}:${attempt}`), 255)
    let password = ''
    for (const byte of stream) {
      if (byte >= limit) continue
      password += preset.alphabet[byte % n]
      if (password.length === rule.length) break
    }
    if (password.length === rule.length && preset.require.every(c => CLASSES[c].test(password))) return password
  }
  throw new Error('Could not derive a password') // unreachable in practice
}

/** Strength of a v1 password, for the UI. */
export const entropyBits = (rule: Pick<PasswordRule, 'preset' | 'length'>) =>
  Math.floor(rule.length * Math.log2(PRESETS[rule.preset].alphabet.length))

/* ------------------------------------------------------------------ */
/* Legacy hashpass (v0)                                                */
/* ------------------------------------------------------------------ */

export const LEGACY_ITERATIONS = 65_536

/**
 * Reproduces hashpass.online (src/pages/Index.vue, the default branch that
 * re-hex-encodes every round). Note the real input order is master first:
 *
 *   combined = master + "-" + service.toLowerCase()      (not trimmed)
 *   repeat 65,536 times: combined = sha256_hex(utf8(combined))
 *   take 16 hex chars, then force [0]='z', [4]='7', [9]='H', [15]='!'
 *
 * Needs the raw master password, and makes it far cheaper to crack if a site
 * leaks the password. Only for services that already use it.
 */
export function legacyPassword(masterPassword: string, serviceName: string): string {
  let combined = `${masterPassword}-${serviceName.toLowerCase()}`
  for (let i = 0; i < LEGACY_ITERATIONS; i++) combined = toHex(sha256(utf8(combined)))
  const chars = combined.slice(0, 16).split('')
  chars[0] = 'z'
  chars[4] = '7'
  chars[9] = 'H'
  chars[15] = '!'
  return chars.join('')
}
