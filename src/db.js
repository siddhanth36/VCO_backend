import { createClient } from '@libsql/client'
import { mkdirSync, readdirSync, readFileSync, existsSync } from 'node:fs'
import { dirname } from 'node:path'
import { scrypt, randomBytes, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { AsyncLocalStorage } from 'node:async_hooks'
import { DatabaseSync } from 'node:sqlite'

const MIGRATIONS = new URL('../migrations/', import.meta.url)

// Which database the server and scripts use (documented in README "Database selection"):
// 1. TURSO_DATABASE_URL set -> Turso (TURSO_AUTH_TOKEN required).
// 2. else DATABASE_PATH set -> that local SQLite file. There is no default path, so a missing Turso URL can never
//    silently fall back to backend/data/vco.db.
// 3. else refuse to start.
export function dbTarget(env) {
  if (env.TURSO_DATABASE_URL) {
    if (!env.TURSO_AUTH_TOKEN) throw new Error('TURSO_DATABASE_URL is set but TURSO_AUTH_TOKEN is missing')
    return { target: env.TURSO_DATABASE_URL, authToken: env.TURSO_AUTH_TOKEN, label: `Turso ${new URL(env.TURSO_DATABASE_URL).host}` }
  }
  if (env.DATABASE_PATH) return { target: env.DATABASE_PATH, label: `local SQLite ${env.DATABASE_PATH}` }
  throw new Error('No database configured: set TURSO_DATABASE_URL + TURSO_AUTH_TOKEN, or DATABASE_PATH for a local SQLite file')
}

// Opens the database and applies every migrations/NNN_*.sql not yet recorded in schema_migrations.
// target: ':memory:', a file path, or a libsql:// URL (Turso; needs authToken). Returns a small async facade whose
// prepare(sql).get/all/run mirrors the old node:sqlite API, so call sites only gained `await`.
// A local file that already has data but no schema_migrations (e.g. the original node:sqlite database) is refused unless
// adoptLegacy is true (env ADOPT_LEGACY_DB=1): adopting it adds a table, and the app would then write to it.
export async function openDb(target, authToken, { adoptLegacy = false } = {}) {
  const remote = /^(libsql|https?|wss?):/.test(target)
  if (!remote && target !== ':memory:') {
    if (existsSync(target) && !adoptLegacy && unmanaged(target))
      throw new Error(`${target} is an existing database this app has never managed (no schema_migrations). ` +
        'It is left untouched. Back it up, then set ADOPT_LEGACY_DB=1 to let the app migrate and use it.')
    mkdirSync(dirname(target), { recursive: true })
  }
  const client = createClient({ url: remote || target === ':memory:' ? target : `file:${target}`, authToken })
  await migrate(client)
  return wrap(client)
}

// Read-only look inside a local file (verified to leave the db, -wal and -shm bytes unchanged).
function unmanaged(file) {
  const d = new DatabaseSync(file, { readOnly: true })
  try {
    const has = (name) => !!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name)
    return !has('schema_migrations') && !!d.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table'").get()
  } finally { d.close() }
}

// node:sqlite bound NaN (e.g. Number('abc') from a URL) as NULL, so lookups simply found nothing (404); libSQL throws instead.
const bind = (args) => args.map((v) => (typeof v === 'number' && !Number.isFinite(v) ? null : v))
const isRead = (sql) => /^\s*(SELECT|WITH|PRAGMA)\b/i.test(sql)

// Request-scoped transactions. Inside db.tx(fn), the first write opens ONE write transaction and every later statement
// (reads too, so they see the request's own writes) goes through it; deferred writes (audit log, notifications) are
// sent as one batch just before COMMIT. Any error rolls everything back. Reads before the first write go straight to
// the database, so password hashing or an upload stream never runs while the write lock is held.
const scope = new AsyncLocalStorage()

const wrap = (client) => {
  // the transaction to use for this statement, opening it on the first write; undefined = no transaction
  const txFor = (write) => {
    const s = scope.getStore()
    if (!s) return undefined
    if (write) s.tx ??= client.transaction('write')
    return s.tx
  }
  const run = async (sql, args, write = !isRead(sql)) => {
    const tx = txFor(write)
    return (tx ? await tx : client).execute({ sql, args: bind(args) })
  }
  return {
    client,
    prepare: (sql) => ({
      get: async (...args) => (await run(sql, args)).rows[0],
      all: async (...args) => (await run(sql, args)).rows,
      run: async (...args) => {
        const r = await run(sql, args)
        return { changes: r.rowsAffected, lastInsertRowid: Number(r.lastInsertRowid) }
      },
      // side-effect write nothing in the request reads back (audit, notifications): queued until commit inside db.tx
      defer: async (...args) => {
        const s = scope.getStore()
        if (s) { s.deferred.push({ sql, args: bind(args) }); return }
        await client.execute({ sql, args: bind(args) })
      },
    }),
    exec: (sql) => client.executeMultiple(sql),
    // all-or-nothing; joins the request's transaction when there is one
    batch: async (stmts) => {
      const tx = txFor(true)
      return tx ? (await tx).batch(stmts) : client.batch(stmts, 'write')
    },
    // Files on disk are not in the transaction: an upload registers onRollback(remove its file), a delete registers
    // afterCommit(remove the file), so disk and database never disagree. Outside db.tx they run immediately / never.
    onRollback: (fn) => { scope.getStore()?.undo.push(fn) },
    afterCommit: async (fn) => { const s = scope.getStore(); if (s) s.after.push(fn); else await fn() },
    // Fire-and-forget work outside any request transaction (own statements, autocommit). The caller does not wait,
    // so e.g. "forgot password" answers in the same time whether or not the account exists.
    detach: (fn) => scope.exit(() => setImmediate(() => fn().catch((e) => console.error('background task failed:', e.message)))),
    async tx(fn) {
      if (scope.getStore()) return fn() // already inside one: join it
      const s = { tx: undefined, deferred: [], undo: [], after: [] }
      return scope.run(s, async () => {
        try {
          const out = await fn()
          if (s.deferred.length) await (await (s.tx ??= client.transaction('write'))).batch(s.deferred)
          if (s.tx) await (await s.tx).commit()
          for (const f of s.after) await f()
          return out
        } catch (e) {
          if (s.tx) await s.tx.then((t) => t.rollback()).catch(() => {}) // nothing from this request stays
          for (const f of s.undo) await f()
          throw e
        } finally {
          if (s.tx) s.tx.then((t) => t.close(), () => {})
        }
      })
    },
    close: () => client.close(),
  }
}

async function migrate(client) {
  // fk_violations is computed inside each migration's transaction; the CHECK makes a broken reference abort the COMMIT.
  await client.execute(`CREATE TABLE IF NOT EXISTS schema_migrations (
    name TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT (datetime('now')),
    fk_violations INTEGER NOT NULL DEFAULT 0 CHECK (fk_violations = 0))`)
  const files = readdirSync(MIGRATIONS).filter((f) => /^\d+_.*\.sql$/.test(f)).sort()
  let done = new Set((await client.execute('SELECT name FROM schema_migrations')).rows.map((r) => r.name))
  if (!done.size) {
    // A database created by the old node:sqlite code tracked progress in PRAGMA user_version (Turso refuses to set it,
    // but reading it is fine and returns 0 there). Record those as applied instead of re-running them.
    const legacy = Number((await client.execute('PRAGMA user_version')).rows[0]?.[0] ?? 0)
    if (legacy) {
      await client.batch(files.slice(0, legacy).map((name) => ({ sql: 'INSERT INTO schema_migrations (name) VALUES (?)', args: [name] })), 'write')
      done = new Set(files.slice(0, legacy))
    }
  }
  for (const f of files.filter((f) => !done.has(f))) {
    // client.migrate = PRAGMA foreign_keys=off; BEGIN; ...; COMMIT; foreign_keys=on. Keys stay off so a migration can rebuild
    // a table (SQLite's documented way to change a CHECK) without DROP TABLE cascading into child rows.
    try {
      await client.migrate([...statements(readFileSync(new URL(f, MIGRATIONS), 'utf8')),
        { sql: 'INSERT INTO schema_migrations (name, fk_violations) VALUES (?, (SELECT count(*) FROM pragma_foreign_key_check))', args: [f] }])
    } catch (e) {
      throw new Error(`Migration ${f} failed: ${/fk_violations/.test(e.message) ? 'foreign key check failed' : e.message}`)
    }
  }
}

// Splits a migration script into single statements (client.migrate takes one per entry). Understands quotes and comments.
// ponytail: no BEGIN...END bodies (triggers) in our migrations; teach this about them if one ever adds a trigger.
export function statements(sql) {
  // comments are kept verbatim (sqlite_master stores them), but a chunk that is only comments is not a statement
  const out = []
  let cur = '', code = false
  for (const t of [...(sql.match(/'(?:[^']|'')*'|"(?:[^"]|"")*"|--[^\n]*|\/\*[\s\S]*?\*\/|;|[^'";\-/]+|[\s\S]/g) ?? []), ';']) {
    if (t === ';') { if (code) out.push(cur.trim()); cur = ''; code = false }
    else { cur += t; code ||= !t.startsWith('--') && !t.startsWith('/*') && t.trim() !== '' }
  }
  return out
}

const scryptAsync = promisify(scrypt)

export async function hashPassword(pw) {
  const salt = randomBytes(16)
  const key = await scryptAsync(pw, salt, 64)
  return `scrypt$${salt.toString('hex')}$${key.toString('hex')}`
}

export async function verifyPassword(pw, stored) {
  const [, salt, hex] = stored.split('$')
  const key = await scryptAsync(pw, Buffer.from(salt, 'hex'), 64)
  return timingSafeEqual(key, Buffer.from(hex, 'hex'))
}
