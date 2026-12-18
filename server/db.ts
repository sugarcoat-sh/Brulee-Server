/**
 * SQLite persistence (better-sqlite3, WAL). The server holds, per identity:
 *  - an id: HMAC(pepper, publicKey). Not the public key, never a username.
 *  - the record: the client's ciphertext, encrypted again at rest with a key
 *    from the pepper, plus a revision number for compare-and-swap.
 * Without the pepper, a copy of this database can't even be matched to a
 * public key, let alone used to test master-password guesses.
 */
import Database from 'better-sqlite3'

const SCHEMA = `
DROP TABLE IF EXISTS sessions;          -- protocol 1 (username + authToken) is gone
DROP TABLE IF EXISTS records_v1;
CREATE TABLE IF NOT EXISTS identities (
  id         BLOB PRIMARY KEY,          -- HMAC-SHA256(pepper, publicKey)
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_records (
  id         BLOB PRIMARY KEY REFERENCES identities(id) ON DELETE CASCADE,
  revision   INTEGER NOT NULL,
  ciphertext BLOB NOT NULL,             -- AES-256-GCM(atRestKey, client ciphertext), AAD = id
  updated_at INTEGER NOT NULL
);
`

export interface RecordRow { revision: number, ciphertext: Buffer }

export type Db = ReturnType<typeof openDb>

export function openDb(file: string) {
  const db = new Database(file)
  // Refuse legacy or unrelated databases without modifying their tables.
  if (db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").get()) {
    db.close()
    throw new Error('Existing users table detected. Use a new DATA_DIR for protocol 2.')
  }
  db.pragma('journal_mode = WAL')
  db.pragma('foreign_keys = ON')
  db.exec(SCHEMA)

  const q = {
    hasIdentity: db.prepare<[Buffer], { id: Buffer }>('SELECT id FROM identities WHERE id = ?'),
    insertIdentity: db.prepare('INSERT INTO identities (id, created_at) VALUES (?, ?)'),
    deleteIdentity: db.prepare('DELETE FROM identities WHERE id = ?'),
    getRecord: db.prepare<[Buffer], RecordRow>('SELECT revision, ciphertext FROM identity_records WHERE id = ?'),
    upsertRecord: db.prepare(`INSERT INTO identity_records (id, revision, ciphertext, updated_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET revision = excluded.revision, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`),
  }

  return {
    raw: db,
    hasIdentity: (id: Buffer) => !!q.hasIdentity.get(id),
    /** Deletes the identity and its record. */
    deleteIdentity: (id: Buffer) => q.deleteIdentity.run(id).changes > 0,
    getRecord: (id: Buffer) => q.getRecord.get(id),
    /**
     * Compare-and-swap on the revision, so two devices can't silently
     * overwrite each other. Creates the identity on its first write.
     * Returns the new revision, or null on conflict.
     */
    putRecord: db.transaction((id: Buffer, baseRevision: number, ciphertext: Buffer) => {
      const current = q.getRecord.get(id)?.revision ?? 0
      if (current !== baseRevision) return null
      if (!q.hasIdentity.get(id)) q.insertIdentity.run(id, Date.now())
      q.upsertRecord.run(id, current + 1, ciphertext, Date.now())
      return current + 1
    }),
  }
}
