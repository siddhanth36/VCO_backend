// Invitation-only onboarding: applications, invitations (Resend stubbed), forced password change, forgot/reset. Run: npm test
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openDb, hashPassword } from '../src/db.js'
import { createApp, passwordProblem } from '../src/server.js'
import { createMailer } from '../src/mail.js'

let server, base, db, dir, admin
const sent = [] // emails the stub "delivered"
let failNext = 0
const mailer = async (m) => {
  if (failNext) { failNext--; throw Object.assign(new Error('Email provider refused the message (422: domain not verified)'), { status: 502 }) }
  sent.push(m)
  return `email_${sent.length}`
}
// everything the server prints, to prove no secret reaches a log
const printed = []
const tap = (k) => { const orig = console[k]; console[k] = (...a) => { printed.push(a.join(' ')); orig(...a) } }

// each request from its own address (via the trusted proxy header) unless a test pins one, so the real login limiter doesn't trip
let n = 0
const call = async (method, path, { body, cookie, ip = `10.0.${n >> 8 & 255}.${n++ & 255}` } = {}) => {
  const headers = { 'x-forwarded-for': ip }
  if (cookie) headers.cookie = cookie
  if (body !== undefined) headers['content-type'] = 'application/json'
  const r = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  return { status: r.status, data: r.headers.get('content-type')?.includes('json') ? await r.json() : null, cookie: r.headers.get('set-cookie')?.split(';')[0] }
}
const post = (path, body, cookie = admin) => call('POST', path, { body, cookie })
const login = (email, password, as) => call('POST', '/api/auth/login', { body: { email, password, ...(as && { as }) } })
const tempOf = (m) => /Temporary password: (\S+)/.exec(m.text)[1]
const tokenOf = (m) => /#\/reset\/([\w-]+)/.exec(m.text)[1]
const until = async (fn) => { for (let i = 0; i < 100 && !fn(); i++) await new Promise((r) => setTimeout(r, 10)); assert.ok(fn(), 'timed out waiting') }

before(async () => {
  tap('log'); tap('error')
  dir = mkdtempSync(join(tmpdir(), 'vco-onboard-'))
  db = await openDb(':memory:')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(await hashPassword('admin-password-1'))
  server = createServer(createApp({ db, uploadDir: dir, mailer, trustProxy: true, portalUrl: 'https://portal.example.test/' })).listen(0)
  base = `http://127.0.0.1:${server.address().port}`
  admin = (await login('admin@x.test', 'admin-password-1')).cookie
})
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }) })

test('a public application keeps its details, reaches Admin → Enquiries, and creates no account', async () => {
  const r = await call('POST', '/api/enquiries', { body: { name: 'Nina Patel', email: 'nina@bakery.test', phone: '+91 98765 43210', company: 'Patel Bakers', service: 'Website', budget: '₹50,000 – ₹1,00,000', message: 'A website for our three bakeries.' } })
  assert.equal(r.status, 201)
  const [e] = (await call('GET', '/api/admin/enquiries', { cookie: admin })).data
  assert.deepEqual([e.name, e.company, e.service, e.budget, e.status], ['Nina Patel', 'Patel Bakers', 'Website', '₹50,000 – ₹1,00,000', 'new'])
  assert.equal(e.message, 'A website for our three bakeries.')
  for (const s of ['contacted', 'discussion', 'confirmed', 'declined']) assert.equal((await call('PATCH', `/api/admin/enquiries/${e.id}`, { cookie: admin, body: { status: s } })).status, 200)
  assert.equal((await call('PATCH', `/api/admin/enquiries/${e.id}`, { cookie: admin, body: { status: 'hired' } })).status, 400)
  assert.equal((await db.prepare(`SELECT count(*) AS n FROM users WHERE email = 'nina@bakery.test'`).get()).n, 0)
})

test('clients start as pending invitation, and one email address means one client', async () => {
  const c = (await post('/api/admin/clients', { name: 'Nina Patel', company: 'Patel Bakers', email: 'nina@bakery.test', phone: '+91 98765 43210' })).data
  assert.equal(c.invite_status, 'pending')
  const dup = await post('/api/admin/clients', { name: 'Someone else', email: 'NINA@bakery.test' })
  assert.equal(dup.status, 409)
  assert.equal((await post('/api/admin/clients', { name: 'No email yet' })).status, 201) // email stays optional until inviting
  const noEmail = (await call('GET', '/api/admin/clients', { cookie: admin })).data.find((x) => x.name === 'No email yet')
  assert.match((await post(`/api/admin/clients/${noEmail.id}/invite`, {})).data.error, /email address/)
})

test('a failed email changes nothing; retrying sends credentials that are never stored or returned in plaintext', async () => {
  const c = (await call('GET', '/api/admin/clients', { cookie: admin })).data.find((x) => x.email === 'nina@bakery.test')
  failNext = 1
  const fail = await post(`/api/admin/clients/${c.id}/invite`, {})
  assert.equal(fail.status, 502)
  assert.match(fail.data.error, /refused/)
  assert.equal((await db.prepare(`SELECT count(*) AS n FROM users WHERE email = ?`).get(c.email)).n, 0, 'no account after a failed send')
  assert.equal((await call('GET', `/api/admin/clients/${c.id}`, { cookie: admin })).data.invite_status, 'pending')

  const ok = await post(`/api/admin/clients/${c.id}/invite`, {})
  assert.equal(ok.status, 200)
  assert.equal(ok.data.invite_status, 'invited')
  assert.ok(ok.data.invited_at)
  const mail = sent.at(-1), temp = tempOf(mail)
  assert.equal(mail.to, 'nina@bakery.test')
  assert.match(mail.subject, /client portal/)
  assert.match(temp, /^[a-zA-Z2-9]{4}(-[a-zA-Z2-9]{4}){3}$/)
  for (const s of ['https://portal.example.test/#/login', 'nina@bakery.test', temp, 'Hi Nina']) assert.ok(mail.html.includes(s) && mail.text.includes(s), s)
  assert.ok(!JSON.stringify(ok.data).includes(temp), 'not in the API response')
  const row = await db.prepare('SELECT * FROM users WHERE email = ?').get(c.email)
  assert.ok(!Object.values(row).some((v) => String(v).includes(temp)), 'not stored in plaintext')
  assert.match(row.password_hash, /^scrypt\$/)
  assert.equal(row.must_change_password, 1)
  const audit = await db.prepare(`SELECT action, detail FROM activity_log WHERE entity = 'clients' AND entity_id = ?`).all(c.id)
  assert.deepEqual(audit.map((a) => a.action), ['create', 'sent portal invitation to nina@bakery.test'])
  assert.ok(!JSON.stringify(audit).includes(temp))

  // a second click within a minute is refused instead of mailing another password
  assert.equal((await post(`/api/admin/clients/${c.id}/invite`, {})).status, 429)
})

test('a temporary password opens only the password-change screen', async () => {
  const temp = tempOf(sent.at(-1))
  const r = await login('nina@bakery.test', temp, 'client')
  assert.equal(r.status, 200)
  assert.equal(r.data.must_change_password, 1)
  const nina = r.cookie
  assert.equal((await call('GET', '/api/auth/me', { cookie: nina })).data.must_change_password, 1)
  for (const p of ['/api/client/overview', '/api/client/projects', '/api/client/messages', '/api/notifications']) {
    const x = await call('GET', p, { cookie: nina })
    assert.equal(x.status, 403, p)
    assert.match(x.data.error, /temporary password/)
  }
  assert.equal((await call('POST', '/api/client/messages', { cookie: nina, body: { body: 'hi' } })).status, 403)
  assert.equal((await call('GET', '/api/admin/clients', { cookie: nina })).status, 403)

  // validation
  const change = (current_password, new_password) => call('POST', '/api/auth/password', { cookie: nina, body: { current_password, new_password } })
  assert.match((await change('wrong', 'A-much-better-pass-9')).data.error, /current password is incorrect/)
  assert.match((await change(temp, 'short1')).data.error, /at least 10/)
  assert.match((await change(temp, 'onlylettersherexx')).data.error, /Mix letters/)
  assert.match((await change(temp, 'nina-2026-portal')).data.error, /email/)
  assert.equal((await change(temp, temp)).status, 400)

  const other = (await login('nina@bakery.test', temp)).cookie // a second session on the temporary password
  assert.equal((await change(temp, 'Bakery-launch-2027')).status, 200)
  assert.equal((await login('nina@bakery.test', temp)).status, 401, 'temporary password no longer works')
  assert.equal((await call('GET', '/api/auth/me', { cookie: other })).status, 401, 'other sessions signed out')
  assert.equal((await call('GET', '/api/client/overview', { cookie: nina })).status, 200, 'this session continues into the portal')
  assert.equal((await call('GET', '/api/auth/me', { cookie: nina })).data.must_change_password, 0)
  assert.equal((await login('nina@bakery.test', 'Bakery-launch-2027', 'client')).status, 200)
  const c = (await call('GET', '/api/admin/clients', { cookie: admin })).data.find((x) => x.email === 'nina@bakery.test')
  assert.equal(c.invite_status, 'active')
  assert.ok((await call('GET', '/api/notifications', { cookie: admin })).data.some((n) => n.title === 'Nina Patel activated their portal account'))
})

test('resending an invitation replaces the password and ends existing sessions', async () => {
  const c = (await call('GET', '/api/admin/clients', { cookie: admin })).data.find((x) => x.email === 'nina@bakery.test')
  const nina = (await login('nina@bakery.test', 'Bakery-launch-2027')).cookie
  await db.prepare(`UPDATE users SET invited_at = datetime('now', '-2 minutes') WHERE email = ?`).run(c.email)
  assert.equal((await post(`/api/admin/clients/${c.id}/invite`, {})).data.invite_status, 'invited')
  assert.equal((await call('GET', '/api/auth/me', { cookie: nina })).status, 401)
  assert.equal((await login('nina@bakery.test', 'Bakery-launch-2027')).status, 401)
  const again = await login('nina@bakery.test', tempOf(sent.at(-1)))
  assert.equal(again.data.must_change_password, 1)
  assert.equal((await db.prepare('SELECT count(*) AS n FROM users WHERE email = ?').get(c.email)).n, 1, 'still one account')
  await call('POST', '/api/auth/password', { cookie: again.cookie, body: { current_password: tempOf(sent.at(-1)), new_password: 'Bakery-launch-2028' } })
})

test('invitations never take over an admin or another client\'s login, and are admin-only', async () => {
  const c = (await post('/api/admin/clients', { name: 'Impostor', email: 'admin@x.test' })).data
  assert.equal((await post(`/api/admin/clients/${c.id}/invite`, {})).status, 409)
  assert.equal((await login('admin@x.test', 'admin-password-1')).status, 200, 'admin password untouched')
  const nina = (await login('nina@bakery.test', 'Bakery-launch-2028')).cookie
  assert.equal((await post(`/api/admin/clients/${c.id}/invite`, {}, nina)).status, 403)
  assert.equal((await post(`/api/admin/clients/${c.id}/invite`, {}, '')).status, 401)
})

test('the Client Login page refuses studio accounts with the usual error', async () => {
  const r = await login('admin@x.test', 'admin-password-1', 'client')
  assert.equal(r.status, 401)
  assert.equal(r.data.error, 'Wrong email or password')
  assert.equal(r.cookie, undefined)
})

test('forgot password: same answer for every address, single-use hashed token, short expiry', async () => {
  const before = sent.length
  const known = await call('POST', '/api/auth/forgot', { body: { email: 'nina@bakery.test' } })
  const unknown = await call('POST', '/api/auth/forgot', { body: { email: 'nobody@bakery.test' } })
  const adminAsk = await call('POST', '/api/auth/forgot', { body: { email: 'admin@x.test' } })
  for (const r of [known, unknown, adminAsk]) { assert.equal(r.status, 200); assert.deepEqual(r.data, { ok: true }) }
  await until(() => sent.length === before + 1)
  await new Promise((r) => setTimeout(r, 50))
  assert.equal(sent.length, before + 1, 'only the client got an email')
  const mail = sent.at(-1), token = tokenOf(mail)
  assert.equal(mail.to, 'nina@bakery.test')
  assert.ok(mail.text.includes(`https://portal.example.test/#/reset/${token}`))
  assert.match(mail.text, /expires in 30 minutes/)
  const row = await db.prepare('SELECT reset_token_hash, reset_expires_at FROM users WHERE email = ?').get('nina@bakery.test')
  assert.ok(row.reset_token_hash && row.reset_token_hash !== token, 'only the hash is stored')
  const mins = (Date.parse(row.reset_expires_at.replace(' ', 'T') + 'Z') - Date.now()) / 60_000
  assert.ok(mins > 28 && mins <= 30, `expiry ${mins}`)

  const reset = (t, password) => call('POST', '/api/auth/reset', { body: { token: t, password } })
  assert.match((await reset('not-a-token', 'Fresh-password-77')).data.error, /invalid or has expired/)
  assert.match((await reset(token, 'weak')).data.error, /at least 10/)
  const session = (await login('nina@bakery.test', 'Bakery-launch-2028')).cookie
  assert.equal((await reset(token, 'Fresh-password-77')).status, 200)
  assert.equal((await reset(token, 'Another-password-88')).status, 400, 'single use')
  assert.equal((await call('GET', '/api/auth/me', { cookie: session })).status, 401, 'sessions ended')
  assert.equal((await login('nina@bakery.test', 'Bakery-launch-2028')).status, 401)
  assert.equal((await login('nina@bakery.test', 'Fresh-password-77', 'client')).status, 200)

  // an expired token is refused
  await call('POST', '/api/auth/forgot', { body: { email: 'nina@bakery.test' } })
  await until(() => sent.length === before + 2)
  const late = tokenOf(sent.at(-1))
  await db.prepare(`UPDATE users SET reset_expires_at = datetime('now', '-1 minute') WHERE email = ?`).run('nina@bakery.test')
  assert.equal((await reset(late, 'Expired-password-99')).status, 400)
})

test('forgot password is rate limited per address and per IP', async () => {
  const before = sent.length
  for (let i = 0; i < 2; i++) await call('POST', '/api/auth/forgot', { body: { email: 'nina@bakery.test' }, ip: '10.9.9.9' }) // 3rd and 4th request this hour for this address
  await new Promise((r) => setTimeout(r, 100))
  assert.ok(sent.length <= before + 1, 'per-address cap')
  for (let i = 0; i < 3; i++) assert.equal((await call('POST', '/api/auth/forgot', { body: { email: `p${i}@y.test` }, ip: '10.9.9.9' })).status, 200)
  const r = await call('POST', '/api/auth/forgot', { body: { email: 'x@y.test' }, ip: '10.9.9.9' })
  assert.equal(r.status, 429) // 6th request from one IP inside 15 minutes
})

test('no temporary password or reset token was ever printed to the server log', () => {
  const secrets = sent.flatMap((m) => [/Temporary password: (\S+)/.exec(m.text)?.[1], /#\/reset\/([\w-]+)/.exec(m.text)?.[1]]).filter(Boolean)
  assert.ok(secrets.length >= 5)
  for (const s of secrets) assert.ok(!printed.some((line) => line.includes(s)), 'secret found in log')
})

test('password rule', () => {
  assert.equal(passwordProblem('Bakery-launch-2027', 'nina@bakery.test'), null)
  assert.ok(passwordProblem('abcdefghij'))
  assert.equal(passwordProblem('12345678901'), 'Mix letters with numbers or symbols')
})

test('Resend client: one retry with the same idempotency key on 5xx, none on 4xx, nothing when unconfigured', async () => {
  const calls = []
  const fake = (responses) => async (url, init) => { calls.push({ url, init }); const [status, body] = responses.shift(); return new Response(JSON.stringify(body), { status }) }
  const send = createMailer({ apiKey: 're_test', from: 'VCO <hello@mail.example.test>', retryDelayMs: 1, fetchImpl: fake([[500, { message: 'busy' }], [200, { id: 'em_1' }]]) })
  assert.equal(await send({ to: 'a@b.test', subject: 's', html: 'h', text: 't' }), 'em_1')
  assert.equal(calls.length, 2)
  assert.equal(calls[0].url, 'https://api.resend.com/emails')
  assert.equal(calls[0].init.headers.Authorization, 'Bearer re_test')
  assert.equal(calls[0].init.headers['Idempotency-Key'], calls[1].init.headers['Idempotency-Key'])
  assert.deepEqual(JSON.parse(calls[0].init.body), { from: 'VCO <hello@mail.example.test>', to: ['a@b.test'], subject: 's', html: 'h', text: 't' })

  calls.length = 0
  const send422 = createMailer({ apiKey: 're_test', from: 'x@y.test', retryDelayMs: 1, fetchImpl: fake([[422, { message: 'The domain is not verified' }]]) })
  await assert.rejects(send422({ to: 'a@b.test' }), /refused the message \(422: The domain is not verified\)/)
  assert.equal(calls.length, 1)
  await assert.rejects(createMailer({})({ to: 'a@b.test' }), (e) => e.status === 503)
})

test('"keep me signed in": unticked = browser-session cookie + 12h server session; default stays 7 days', async () => {
  const short = await call('POST', '/api/auth/login', { body: { email: 'nina@bakery.test', password: 'Fresh-password-77', as: 'client', remember: false } })
  const long = await call('POST', '/api/auth/login', { body: { email: 'nina@bakery.test', password: 'Fresh-password-77', as: 'client', remember: true } })
  const studio = await call('POST', '/api/auth/login', { body: { email: 'admin@x.test', password: 'admin-password-1' } })
  const raw = async (email, password, remember) => (await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '10.7.7.' + Math.floor(Math.random() * 200) }, body: JSON.stringify({ email, password, remember }) })).headers.get('set-cookie')
  assert.doesNotMatch(await raw('nina@bakery.test', 'Fresh-password-77', false), /Max-Age/)
  assert.match(await raw('nina@bakery.test', 'Fresh-password-77', true), /Max-Age=604800/)
  assert.match(await raw('admin@x.test', 'admin-password-1'), /Max-Age=604800/, 'studio sign-in unchanged')
  const hours = async (cookie) => (Date.parse((await call('GET', '/api/auth/session', { cookie })).data.expires_at.replace(' ', 'T') + 'Z') - Date.now()) / 3_600_000
  const h = await hours(short.cookie)
  assert.ok(h > 11.9 && h <= 12, `short session ${h}h`)
  assert.ok(await hours(long.cookie) > 167, 'remembered session lasts 7 days')
  assert.ok(await hours(studio.cookie) > 167)
})

test('account security: session count, sign out other devices, only ever your own sessions', async () => {
  const a = (await login('nina@bakery.test', 'Fresh-password-77', 'client')).cookie
  const b = (await login('nina@bakery.test', 'Fresh-password-77', 'client')).cookie
  const before = (await call('GET', '/api/auth/session', { cookie: a })).data
  assert.ok(before.active_sessions >= 2)
  const r = await post('/api/auth/logout-others', {}, a)
  assert.equal(r.status, 200)
  assert.ok(r.data.signed_out >= 1)
  assert.equal((await call('GET', '/api/auth/me', { cookie: b })).status, 401, 'other device signed out')
  assert.equal((await call('GET', '/api/auth/me', { cookie: a })).status, 200, 'this device stays')
  assert.equal((await call('GET', '/api/auth/session', { cookie: a })).data.active_sessions, 1)
  assert.equal((await call('GET', '/api/auth/me', { cookie: admin })).status, 200, "another user's sessions untouched")
  assert.equal((await call('GET', '/api/auth/session')).status, 401)
  assert.equal((await call('POST', '/api/auth/logout-others', { body: {} })).status, 401)
})
