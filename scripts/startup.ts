import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import Database from 'better-sqlite3'

const dir = mkdtempSync(join(tmpdir(), 'brulee-startup-'))
const file = join(dir, 'brulee.sqlite')

function expectRefusal(pepper: string, reason: RegExp) {
  const result = spawnSync(process.execPath, ['server/main.ts'], {
    env: { NODE_ENV: 'production', HOST: '127.0.0.1', PORT: '0', DATA_DIR: dir, BRULEE_PEPPER: pepper },
    encoding: 'utf8',
    timeout: 5000,
  })
  assert.equal(result.status, 1)
  assert.match(result.stderr, reason)
}

try {
  expectRefusal('', /BRULEE_PEPPER is required/)
  expectRefusal(randomBytes(16).toString('base64'), /at least 32 bytes/)
  assert.equal(existsSync(file), false)
  assert.equal(existsSync(join(dir, 'dev-pepper')), false)

  const db = new Database(file)
  try {
    db.exec('CREATE TABLE users (id INTEGER); INSERT INTO users VALUES (42)')
    expectRefusal(randomBytes(32).toString('base64'), /Existing users table/)
    assert.deepEqual(db.prepare('SELECT id FROM users').get(), { id: 42 })
  }
  finally {
    db.close()
  }
  console.log('✓ invalid production configuration and legacy databases refused safely')
}
finally {
  rmSync(dir, { recursive: true, force: true })
}
