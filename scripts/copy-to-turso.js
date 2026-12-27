// One-off: copy a local SQLite snapshot into a Turso database, then prove the copy is exact.
// Usage: node --env-file=.env scripts/copy-to-turso.js <snapshot.db> <expected-turso-host> [--dry-run | --verify]
// - reads the snapshot read-only (point it at a backup copy, never the live data/vco.db)
// - refuses unless TURSO_DATABASE_URL's host is exactly <expected-turso-host>
// - applies migrations through openDb, then copies every non-empty table except users/sessions in ONE write batch
// - refuses to overwrite data: a target table must be empty or hold exactly the rows the migrations seed (001/002 seed
//   logos, portfolio_items, pricing_plans); those seed rows are replaced by the snapshot's rows
import { DatabaseSync } from 'node:sqlite'
import { readdirSync } from 'node:fs'
import { openDb } from '../src/db.js'

const [src, expectedHost, flag] = process.argv.slice(2)
const { TURSO_DATABASE_URL: url, TURSO_AUTH_TOKEN: token } = process.env
if (!src || !expectedHost) { console.error('usage: copy-to-turso.js <snapshot.db> <expected-turso-host> [--dry-run | --verify]'); process.exit(1) }
if (!url || !token) { console.error('TURSO_DATABASE_URL and TURSO_AUTH_TOKEN must be set'); process.exit(1) }
const host = new URL(url).host
if (host !== expectedHost) { console.error(`refusing: TURSO_DATABASE_URL points at ${host}, not ${expectedHost}`); process.exit(1) }

const SKIP = new Set(['users', 'sessions', 'schema_migrations']) // logins are recreated with create-admin, never copied
const local = new DatabaseSync(src, { readOnly: true })
const q = (sql) => local.prepare(sql).all()
const tables = q("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").map((t) => t.name)
const rowsOf = (t) => q(`SELECT * FROM "${t}" ORDER BY rowid`).map((r) => ({ ...r }))
const copy = tables.filter((t) => !SKIP.has(t) && rowsOf(t).length)
console.log(`source ${src}: integrity ${q('PRAGMA integrity_check')[0].integrity_check}, fk violations ${q('PRAGMA foreign_key_check').length}`)
console.log('will copy:', copy.map((t) => `${t}(${rowsOf(t).length})`).join(' ') || 'nothing')
const skipped = [...SKIP].filter((t) => tables.includes(t) && rowsOf(t).length)
if (skipped.length) console.log('not copied (by design):', skipped.map((t) => `${t}(${rowsOf(t).length})`).join(' '))

console.log(`target ${host}: applying migrations`)
const db = await openDb(url, token)
const seed = await openDb(':memory:') // what the migrations alone put in each table
// *_at columns default to datetime('now'), so they differ between any two seedings; everything else must match exactly
const dump = async (d, t) => JSON.stringify((await d.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all())
  .map((r) => Object.fromEntries(Object.entries(r).filter(([k]) => !k.endsWith('_at')))))
if (flag === '--verify') console.log('verify only: nothing copied') // re-check an earlier copy
else {
  const replace = new Set()
  for (const t of copy) {
    const target = await dump(db, t)
    if (target === '[]') continue
    if (target !== await dump(seed, t)) { console.error(`refusing: target ${t} has rows that are not the migration seed`); process.exit(1) }
    replace.add(t)
  }
  console.log('seed rows to replace:', [...replace].join(' ') || 'none')
  if (flag === '--dry-run') { console.log('dry run: nothing copied'); process.exit(0) }

  // one write transaction: everything lands or nothing does. Ids are copied, so every reference stays intact.
  const stmts = []
  for (const t of copy) {
    if (replace.has(t)) stmts.push({ sql: `DELETE FROM "${t}"`, args: [] })
    for (const row of rowsOf(t)) {
      const cols = Object.keys(row)
      stmts.push({ sql: `INSERT INTO "${t}" (${cols.map((c) => `"${c}"`)}) VALUES (${cols.map(() => '?')})`, args: Object.values(row) })
    }
  }
  await db.batch(stmts)
  console.log(`copied: ${stmts.length} statements in one transaction`)
}

// verification: schema, counts and full contents of every table, integrity, foreign keys, migration record
let ok = true
const check = (label, pass) => { console.log(`${pass ? 'OK  ' : 'FAIL'} ${label}`); ok &&= pass }
const shape = (rows) => JSON.stringify(rows.filter((r) => !/schema_migrations/.test(r.name)).map((r) => [r.type, r.name, r.sql]))
check('schema identical to source', shape(q("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name")) ===
  shape(await db.prepare("SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'libsql_%' AND name NOT LIKE '_litestream%' ORDER BY name").all()))
console.log('  table                local  turso  contents')
for (const t of tables) {
  const remote = (await db.prepare(`SELECT * FROM "${t}" ORDER BY rowid`).all()).map((r) => ({ ...r }))
  const same = JSON.stringify(SKIP.has(t) ? [] : rowsOf(t)) === JSON.stringify(remote)
  if (t !== 'schema_migrations') ok &&= same
  console.log(`  ${t.padEnd(20)} ${String(rowsOf(t).length).padStart(5)}  ${String(remote.length).padStart(5)}  ${t === 'schema_migrations' ? '-' : same ? 'identical' : 'DIFFERENT'}${SKIP.has(t) && t !== 'schema_migrations' ? ' (not copied)' : ''}`)
}
check('integrity_check = ok', (await db.prepare('PRAGMA integrity_check').get())[0] === 'ok')
check('foreign_key_check: no violations', (await db.prepare('SELECT count(*) AS n FROM pragma_foreign_key_check').get()).n === 0)
const files = readdirSync(new URL('../migrations/', import.meta.url)).filter((f) => /^\d+_.*\.sql$/.test(f)).sort()
check(`schema_migrations = ${files.join(', ')}`, JSON.stringify((await db.prepare('SELECT name FROM schema_migrations ORDER BY name').all()).map((r) => r.name)) === JSON.stringify(files))
db.close()
console.log(ok ? 'VERIFIED' : 'VERIFICATION FAILED')
process.exit(ok ? 0 : 1)
