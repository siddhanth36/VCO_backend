// libSQL layer: migration tracking, constraint errors -> 409, all-or-nothing batches. Run: npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync, readdirSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createClient } from '@libsql/client'
import { openDb, hashPassword, statements, dbTarget } from '../src/db.js'
import { createApp } from '../src/server.js'

const MIGRATIONS = readdirSync(new URL('../migrations/', import.meta.url)).filter((f) => f.endsWith('.sql')).sort()

test('migrations are recorded in schema_migrations and never re-run', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vco-db-'))
  try {
    const file = join(dir, 'x.db')
    const db = await openDb(file)
    assert.deepEqual((await db.prepare('SELECT name, fk_violations FROM schema_migrations ORDER BY name').all()).map((r) => [r.name, r.fk_violations]),
      MIGRATIONS.map((f) => [f, 0]))
    db.close()
    const again = await openDb(file) // reopening applies nothing: the seeded pricing rows are not duplicated
    assert.equal((await again.prepare('SELECT count(*) AS n FROM pricing_plans').get()).n, 10)
    again.close()
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('a database migrated by the old node:sqlite code (PRAGMA user_version) is adopted, not re-migrated', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vco-db-'))
  try {
    const file = join(dir, 'legacy.db')
    const old = createClient({ url: `file:${file}` })
    for (const f of MIGRATIONS) await old.executeMultiple(readFileSync(new URL(`../migrations/${f}`, import.meta.url), 'utf8'))
    await old.execute(`PRAGMA user_version = ${MIGRATIONS.length}`)
    old.close()
    // without the explicit opt-in the file is refused and left byte-for-byte untouched
    const bytes = readFileSync(file)
    await assert.rejects(openDb(file), /never managed/)
    assert.ok(readFileSync(file).equals(bytes))
    assert.equal(existsSync(`${file}-wal`), false)
    const db = await openDb(file, undefined, { adoptLegacy: true })
    assert.equal((await db.prepare('SELECT count(*) AS n FROM schema_migrations').get()).n, MIGRATIONS.length)
    assert.equal((await db.prepare('SELECT count(*) AS n FROM pricing_plans').get()).n, 10)
    db.close()
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('statement splitter respects quotes and comments', () => {
  assert.deepEqual(statements("-- c;\nSELECT 'a;b'; /* x; */ ;\nSELECT \"q;\" -- t;\n"), ["-- c;\nSELECT 'a;b'", 'SELECT "q;" -- t;'])
})

test('batch is all-or-nothing', async () => {
  const db = await openDb(':memory:')
  await assert.rejects(db.batch([
    { sql: "INSERT INTO clients (id, name) VALUES (1, 'kept?')", args: [] },
    { sql: "INSERT INTO clients (id, name) VALUES (1, 'duplicate id')", args: [] },
  ]), { code: 'SQLITE_CONSTRAINT' })
  assert.equal((await db.prepare('SELECT count(*) AS n FROM clients').get()).n, 0)
})

test('constraint violations become 409, not 500', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'vco-db-'))
  const db = await openDb(':memory:')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(await hashPassword('admin-password-1'))
  const server = createServer(createApp({ db, uploadDir: dir })).listen(0)
  const base = `http://127.0.0.1:${server.address().port}`
  try {
    const call = (method, path, body, cookie) => fetch(base + path, { method, headers: { 'content-type': 'application/json', ...(cookie && { cookie }) }, body: body && JSON.stringify(body) })
    const cookie = (await call('POST', '/api/auth/login', { email: 'admin@x.test', password: 'admin-password-1' })).headers.get('set-cookie').split(';')[0]

    const dup = await call('POST', '/api/admin/users', { email: 'admin@x.test', password: 'another-password', role: 'admin' }, cookie)
    assert.equal(dup.status, 409)
    assert.match((await dup.json()).error, /^Already exists: users\.email$/)

    const orphan = await call('POST', '/api/admin/invoices', { client_id: 999, number: 'X-1', amount: 100 }, cookie)
    assert.equal(orphan.status, 409)
    assert.match((await orphan.json()).error, /linked to something/)

    const c = await (await call('POST', '/api/admin/clients', { name: 'Acme' }, cookie)).json()
    assert.equal((await call('POST', '/api/admin/invoices', { client_id: c.id, number: 'A-1', amount: 100 }, cookie)).status, 201)
    const restricted = await call('DELETE', `/api/admin/clients/${c.id}`, undefined, cookie) // invoices ON DELETE RESTRICT
    assert.equal(restricted.status, 409)
    assert.equal((await call('GET', `/api/admin/clients/${c.id}`, undefined, cookie)).status, 200)
  } finally { server.close(); rmSync(dir, { recursive: true, force: true }) }
})

test('database selection: Turso first, then an explicit DATABASE_PATH, never a silent default', () => {
  assert.throws(() => dbTarget({}), /No database configured/)
  assert.throws(() => dbTarget({ TURSO_DATABASE_URL: 'libsql://x.turso.io' }), /TURSO_AUTH_TOKEN is missing/)
  assert.equal(dbTarget({ DATABASE_PATH: '/tmp/a.db' }).target, '/tmp/a.db')
  const t = dbTarget({ TURSO_DATABASE_URL: 'libsql://x.turso.io', TURSO_AUTH_TOKEN: 's3cret', DATABASE_PATH: '/tmp/a.db' })
  assert.equal(t.target, 'libsql://x.turso.io')
  assert.equal(t.label.includes('s3cret'), false)
})

// ---------- rollback: a failing audit or notification write must undo the whole request ----------
// Failures are injected with a test-only trigger, the way a full disk or a lost connection would fail the statement.
const fail = (table) => `CREATE TRIGGER fail_${table} BEFORE INSERT ON ${table} BEGIN SELECT RAISE(ABORT, '${table} write failed'); END`
async function rollbackApp() {
  const dir = mkdtempSync(join(tmpdir(), 'vco-tx-'))
  const db = await openDb(':memory:')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(await hashPassword('admin-password-1'))
  await db.exec(`INSERT INTO clients (id, name) VALUES (1, 'Acme');
    INSERT INTO projects (id, client_id, name, status, due_on) VALUES (10, 1, 'Acme site', 'planning', '2027-01-01');`)
  await db.prepare(`INSERT INTO users (email, password_hash, role, client_id) VALUES ('acme@x.test', ?, 'client', 1)`).run(await hashPassword('client-password-1'))
  const server = createServer(createApp({ db, uploadDir: dir })).listen(0)
  const base = `http://127.0.0.1:${server.address().port}`
  const call = (method, path, { body, cookie, raw } = {}) => fetch(base + path, { method,
    headers: { ...(cookie && { cookie }), ...((body !== undefined || raw) && { 'content-type': 'application/json' }) },
    body: raw ?? (body === undefined ? undefined : JSON.stringify(body)) })
  const login = async (email, password) => (await call('POST', '/api/auth/login', { body: { email, password } })).headers.get('set-cookie')?.split(';')[0]
  const admin = await login('admin@x.test', 'admin-password-1'), acme = await login('acme@x.test', 'client-password-1')
  const count = async (t, where = '1') => (await db.prepare(`SELECT count(*) AS n FROM ${t} WHERE ${where}`).get()).n
  const close = () => { server.close(); rmSync(dir, { recursive: true, force: true }) }
  return { db, dir, call, login, admin, acme, count, close }
}

test('rollback: failed audit write undoes a project update and its client notification', async () => {
  const t = await rollbackApp()
  try {
    const [logs, notes] = [await t.count('activity_log'), await t.count('notifications')]
    await t.db.exec(fail('activity_log'))
    const r = await t.call('PATCH', '/api/admin/projects/10', { cookie: t.admin, body: { status: 'development', progress: 50 } })
    assert.ok(r.status >= 400, `expected failure, got ${r.status}`)
    const p = await t.db.prepare('SELECT status, progress FROM projects WHERE id = 10').get()
    assert.deepEqual({ ...p }, { status: 'planning', progress: 0 })
    assert.equal(await t.count('activity_log'), logs)
    assert.equal(await t.count('notifications'), notes)
  } finally { t.close() }
})

test('rollback: failed notification write undoes an approved deadline request (request, project date, audit)', async () => {
  const t = await rollbackApp()
  try {
    const req = await (await t.call('POST', '/api/client/requests', { cookie: t.acme, body: { project_id: 10, kind: 'deadline', title: 'Later', body: 'x', requested_due_on: '2027-06-01' } })).json()
    const logs = await t.count('activity_log')
    await t.db.exec(fail('notifications'))
    const r = await t.call('PATCH', `/api/admin/requests/${req.id}`, { cookie: t.admin, body: { status: 'approved', response: 'ok' } })
    assert.ok(r.status >= 400)
    assert.equal((await t.db.prepare('SELECT due_on FROM projects WHERE id = 10').get()).due_on, '2027-01-01')
    const cr = await t.db.prepare('SELECT status, decided_at FROM change_requests WHERE id = ?').get(req.id)
    assert.deepEqual({ ...cr }, { status: 'open', decided_at: null })
    assert.equal(await t.count('activity_log'), logs)
  } finally { t.close() }
})

test('rollback: failed notification write leaves no enquiry, no audit row', async () => {
  const t = await rollbackApp()
  try {
    const logs = await t.count('activity_log')
    await t.db.exec(fail('notifications'))
    const r = await t.call('POST', '/api/enquiries', { body: { name: 'Ann', email: 'ann@x.test', message: 'Hello there' } })
    assert.ok(r.status >= 400)
    assert.equal(await t.count('enquiries'), 0)
    assert.equal(await t.count('activity_log'), logs)
  } finally { t.close() }
})

test('rollback: failed audit write on login creates no session and sets no cookie', async () => {
  const t = await rollbackApp()
  try {
    const sessions = await t.count('sessions')
    await t.db.exec(fail('activity_log'))
    assert.equal(await t.login('admin@x.test', 'admin-password-1'), undefined)
    assert.equal(await t.count('sessions'), sessions)
  } finally { t.close() }
})

test('rollback: reorder stays all-or-nothing together with its audit row', async () => {
  const t = await rollbackApp()
  try {
    const before = (await t.db.prepare('SELECT id FROM pricing_plans ORDER BY sort, id').all()).map((r) => r.id)
    await t.db.exec(fail('activity_log'))
    const r = await t.call('POST', '/api/admin/pricing/reorder', { cookie: t.admin, body: { ids: [...before].reverse() } })
    assert.ok(r.status >= 400)
    assert.deepEqual((await t.db.prepare('SELECT id FROM pricing_plans ORDER BY sort, id').all()).map((r) => r.id), before)
  } finally { t.close() }
})

test('rollback: failed upload leaves no row and no orphan file; failed delete keeps row and file', async () => {
  const t = await rollbackApp()
  try {
    const png = Buffer.from('89504e470d0a1a0a0000', 'hex')
    const ok = await (await t.call('POST', '/api/admin/files?project_id=10', { cookie: t.admin, raw: png })).json()
    const files = () => readdirSync(join(t.dir, 'private'))
    assert.equal(files().length, 1)
    await t.db.exec(fail('activity_log'))
    assert.ok((await t.call('POST', '/api/admin/files?project_id=10', { cookie: t.admin, raw: png })).status >= 400)
    assert.equal(await t.count('project_files'), 1)
    assert.equal(files().length, 1) // the second file was removed on rollback
    assert.ok((await t.call('DELETE', `/api/admin/files/${ok.id}`, { cookie: t.admin })).status >= 400)
    assert.equal(await t.count('project_files'), 1)
    assert.equal(files().length, 1) // rolled-back delete kept its file
    await t.db.exec('DROP TRIGGER fail_activity_log')
    assert.equal((await t.call('DELETE', `/api/admin/files/${ok.id}`, { cookie: t.admin })).status, 200)
    assert.equal(files().length, 0) // committed delete removed it
  } finally { t.close() }
})

test('success path: change, audit row and notification all land together', async () => {
  const t = await rollbackApp()
  try {
    assert.equal((await t.call('PATCH', '/api/admin/projects/10', { cookie: t.admin, body: { progress: 30 } })).status, 200)
    assert.equal((await t.db.prepare('SELECT progress FROM projects WHERE id = 10').get()).progress, 30)
    assert.equal(await t.count('activity_log', "action = 'changed progress' AND new_value = '30'"), 1)
    assert.equal(await t.count('notifications', "title LIKE 'Acme site: progress 30%'"), 1)
  } finally { t.close() }
})
