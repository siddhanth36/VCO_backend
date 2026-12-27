// Regression tests for the production-readiness audit fixes. Run: npm test
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { randomUUID } from 'node:crypto'
import { openDb, hashPassword } from '../src/db.js'
import { createApp } from '../src/server.js'

let db, dir
const servers = []
const start = (opts = {}) => {
  const s = createServer(createApp({ db, uploadDir: dir, trustProxy: true, ...opts })).listen(0)
  servers.push(s)
  return `http://127.0.0.1:${s.address().port}`
}
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'vco-sec-'))
  db = await openDb(':memory:')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(await hashPassword('admin-password-1'))
})
after(() => { for (const s of servers) s.close(); rmSync(dir, { recursive: true, force: true }) })

const login = (base, email, password, xff) => fetch(base + '/api/auth/login', {
  method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': xff }, body: JSON.stringify({ email, password }),
})

test('a spoofed X-Forwarded-For prefix cannot dodge the login rate limit', async () => {
  const base = start()
  // nginx appends the real client address; everything before it is attacker-controlled
  const codes = []
  for (let i = 0; i < 11; i++) codes.push((await login(base, 'nobody@x.test', 'wrong-pass-1', `10.0.0.${i}, 203.0.113.9`)).status)
  assert.deepEqual(codes.slice(0, 10), Array(10).fill(401))
  assert.equal(codes[10], 429)
})

test('one account is rate limited across many IPs', async () => {
  const base = start()
  let last
  for (let i = 0; i < 21; i++) last = (await login(base, 'Admin@x.test', 'wrong-pass-1', `198.51.100.${i}`)).status
  assert.equal(last, 429)
  // other accounts are unaffected
  assert.equal((await login(base, 'other@x.test', 'wrong-pass-1', '198.51.100.250')).status, 401)
})

test('health check answers 200 when the database is reachable', async () => {
  const r = await fetch(start() + '/api/health')
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { ok: true })
  assert.equal(r.headers.get('cache-control'), 'no-store')
})

test('HSTS is sent only when secure cookies (production) are on', async () => {
  assert.equal((await fetch(start() + '/api/health')).headers.get('strict-transport-security'), null)
  assert.match((await fetch(start({ secureCookies: true }) + '/api/health')).headers.get('strict-transport-security'), /max-age=31536000/)
})

test('malformed URL escapes answer 400, not 500', async () => {
  const r = await fetch(start() + '/uploads/%E0%A4%A')
  assert.equal(r.status, 400)
})

test('a file read error does not crash the server', async () => {
  const base = start()
  const name = `${randomUUID()}.png`
  mkdirSync(join(dir, 'public', name)) // exists, but reading it fails (EISDIR); unhandled, this killed the process
  await assert.rejects(fetch(base + '/uploads/' + name).then((r) => r.arrayBuffer()))
  assert.equal((await fetch(base + '/api/health')).status, 200)
})

test('admin-created passwords follow the password rule', async () => {
  const base = start()
  const cookie = (await login(base, 'admin@x.test', 'admin-password-1', '192.0.2.1')).headers.get('set-cookie').split(';')[0]
  const r = await fetch(base + '/api/admin/users', {
    method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ email: 'weak@x.test', role: 'admin', password: 'aaaaaaaaaaaa' }),
  })
  assert.equal(r.status, 400)
  assert.match((await r.json()).error, /Mix letters/)
})
