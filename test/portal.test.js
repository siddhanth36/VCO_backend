// Project management + client portal: features and the isolation guarantees. Run: npm test
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openDb, hashPassword } from '../src/db.js'
import { createApp } from '../src/server.js'

let server, base, db, dir, app, admin, acme, globex
const png = Buffer.from('89504e470d0a1a0a0000', 'hex')

const call = async (method, path, { body, cookie, origin, raw, type } = {}) => {
  const headers = {}
  if (cookie) headers.cookie = cookie
  if (origin) headers.origin = origin
  if (body !== undefined || raw) headers['content-type'] = type ?? 'application/json'
  const r = await fetch(base + path, { method, headers, body: raw ?? (body === undefined ? undefined : JSON.stringify(body)) })
  return { status: r.status, data: r.headers.get('content-type')?.includes('json') ? await r.json() : await r.arrayBuffer() }
}
const login = async (email, password) => {
  const r = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) })
  assert.equal(r.status, 200)
  return r.headers.get('set-cookie').split(';')[0]
}
const get = (path, cookie) => call('GET', path, { cookie }).then((r) => r.data)
const patch = (path, body, cookie = admin) => call('PATCH', path, { cookie, body })
const post = (path, body, cookie = admin) => call('POST', path, { cookie, body })

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'vco-portal-'))
  db = await openDb(':memory:')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(await hashPassword('admin-password-1'))
  await db.exec(`INSERT INTO clients (id, name) VALUES (1, 'Acme'), (2, 'Globex');
    INSERT INTO projects (id, client_id, name, status) VALUES (10, 1, 'Acme site', 'planning'), (20, 2, 'Globex app', 'development');`)
  for (const [email, cid] of [['acme@x.test', 1], ['globex@x.test', 2]])
    await db.prepare(`INSERT INTO users (email, name, password_hash, role, client_id) VALUES (?, ?, ?, 'client', ?)`).run(email, email.split('@')[0], await hashPassword('client-password-1'), cid)
  app = createApp({ db, uploadDir: dir, origins: [] })
  server = createServer(app).listen(0)
  base = `http://127.0.0.1:${server.address().port}`
  admin = await login('admin@x.test', 'admin-password-1')
  acme = await login('acme@x.test', 'client-password-1')
  globex = await login('globex@x.test', 'client-password-1')
})
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }) })

const notes = (who) => get('/api/notifications', who).then((n) => n.map((x) => x.title))

test('admin timeline control: status, progress, deadline changes are audited and reach the client', async () => {
  assert.equal((await patch('/api/admin/projects/10', { status: 'active' })).status, 400) // old status no longer valid
  let r = await patch('/api/admin/projects/10', { status: 'design', progress: 25, start_on: '2027-01-10', due_on: '2027-03-01', budget: 9900000, internal_notes: 'SECRET-NOTE', priority: 'high', category: 'Website' })
  assert.equal(r.status, 200)
  r = await patch('/api/admin/projects/10', { due_on: '2027-04-01', due_reason: 'Client added two pages' })
  assert.equal(r.data.due_on, '2027-04-01')

  const hist = await get('/api/admin/activity?project_id=10', admin)
  const moved = hist.find((a) => a.action === 'changed delivery date' && a.new_value === '2027-04-01')
  assert.equal(moved.old_value, '2027-03-01')
  assert.equal(moved.detail, 'Client added two pages') // internal reason kept for the admin
  assert.ok(hist.some((a) => a.action === 'changed status' && a.old_value === 'planning' && a.new_value === 'design'))
  assert.ok(hist.some((a) => a.action === 'changed progress' && a.old_value === '0' && a.new_value === '25'))

  const overview = await get('/api/client/overview', acme)
  assert.equal(overview.projects[0].due_on, '2027-04-01') // the portal shows the new date immediately
  const detail = await get('/api/client/projects/10', acme)
  const seen = detail.history.find((h) => h.action === 'changed delivery date' && h.new_value === '2027-04-01')
  assert.deepEqual(Object.keys(seen).sort(), ['action', 'created_at', 'id', 'new_value', 'old_value']) // no reason, no who
  for (const body of [overview, detail]) for (const secret of ['budget', 'internal_notes', 'SECRET-NOTE', 'priority', 'Client added two pages'])
    assert.ok(!JSON.stringify(body).includes(secret), `client response leaked ${secret}`)
  assert.ok((await notes(acme)).some((t) => t.includes('delivery date 2027-04-01')))
  assert.ok(!(await notes(globex)).some((t) => t.includes('Acme')))

  r = await patch('/api/admin/projects/10', { status: 'completed' })
  assert.ok(r.data.completed_on) // actual completion recorded automatically
  await patch('/api/admin/projects/10', { status: 'development', completed_on: null })
})

test('milestones: client sees only visible ones and can approve only its own awaiting milestone', async () => {
  const vis = (await post('/api/admin/milestones', { project_id: 10, title: 'UI design', start_on: '2027-01-10', due_on: '2027-02-01', client_visible: true })).data
  const hid = (await post('/api/admin/milestones', { project_id: 10, title: 'Internal QA plan', client_visible: false })).data
  const ms = (await get('/api/client/projects/10', acme)).milestones.map((m) => m.title)
  assert.deepEqual(ms, ['UI design'])
  assert.ok(!(await notes(acme)).some((t) => t.includes('Internal QA plan')))

  assert.equal((await post(`/api/client/milestones/${vis.id}/approve`, {}, acme)).status, 409) // not awaiting yet
  await patch(`/api/admin/milestones/${vis.id}`, { status: 'awaiting_approval' })
  assert.ok((await notes(acme)).includes('Approval requested: UI design'))
  assert.equal((await get('/api/client/overview', acme)).approvals.length, 1)
  assert.equal((await post(`/api/client/milestones/${vis.id}/approve`, {}, globex)).status, 404) // other client
  assert.equal((await post(`/api/client/milestones/${hid.id}/approve`, {}, acme)).status, 404) // hidden milestone
  assert.equal((await post(`/api/client/milestones/${vis.id}/approve`, {}, acme)).status, 200)
  const m = (await get('/api/client/projects/10', acme)).milestones[0]
  assert.equal(m.status, 'done'); assert.ok(m.approved_at); assert.equal(m.progress, 100)
  assert.ok((await notes(admin)).some((t) => t.includes('client approved "UI design"')))

  await post('/api/admin/milestones/reorder', { ids: [hid.id, vis.id] })
  assert.deepEqual((await get('/api/admin/milestones?project_id=10', admin)).map((x) => x.id), [hid.id, vis.id])
})

test('updates and files: only published updates and client-visible files reach the client', async () => {
  const u = (await post('/api/admin/updates', { project_id: 10, title: 'Homepage design done', body: 'Moving into development.', published: false })).data
  assert.equal((await get('/api/client/projects/10', acme)).updates.length, 0)
  await patch(`/api/admin/updates/${u.id}`, { published: true })
  const ups = (await get('/api/client/projects/10', acme)).updates
  assert.equal(ups[0].title, 'Homepage design done'); assert.ok(ups[0].published_at)
  assert.ok((await notes(acme)).some((t) => t.includes('New update on Acme site')))

  const shared = (await call('POST', '/api/admin/files?project_id=10&client_visible=1&name=preview.png&description=Homepage%20preview', { cookie: admin, raw: png, type: 'image/png' })).data
  const hidden = (await call('POST', '/api/admin/files?project_id=10&name=internal.png', { cookie: admin, raw: png, type: 'image/png' })).data
  const files = (await get('/api/client/projects/10', acme)).files
  assert.deepEqual(files.map((f) => [f.id, f.description]), [[shared.id, 'Homepage preview']])
  assert.equal((await call('GET', `/api/files/${shared.id}`, { cookie: acme })).status, 200)
  assert.equal((await call('GET', `/api/files/${hidden.id}`, { cookie: acme })).status, 404)
  assert.equal((await call('GET', `/api/files/${shared.id}`, { cookie: globex })).status, 404)
  assert.equal((await call('GET', `/api/files/${shared.id}`)).status, 401)
  assert.ok((await notes(acme)).some((t) => t === 'New file on Acme site: preview.png'))
})

test('change requests: clients ask, only an approved deadline request moves the official date', async () => {
  assert.equal((await post('/api/client/requests', { project_id: 20, kind: 'query', title: 'x', body: 'y' }, acme)).status, 404) // not theirs
  assert.equal((await post('/api/client/requests', { project_id: 10, kind: 'deadline', title: 'Later please', body: 'Content is late' }, acme)).status, 400) // date required
  const req = (await post('/api/client/requests', { project_id: 10, kind: 'deadline', title: 'Later please', body: 'Content is late', requested_due_on: '2027-05-15' }, acme)).data
  assert.equal((await get('/api/client/projects/10', acme)).due_on, '2027-04-01') // nothing changes until approved
  assert.equal((await post('/api/admin/requests', { status: 'open' })).status, 405) // admins decide, they don't file
  assert.ok((await notes(admin)).some((t) => t === 'New deadline request on Acme site'))
  const open = await get('/api/admin/requests?status=open', admin)
  assert.equal(open[0].project_name, 'Acme site')

  await patch(`/api/admin/requests/${req.id}`, { status: 'approved', response: 'Agreed, new date set.' })
  const p = await get('/api/client/projects/10', acme)
  assert.equal(p.due_on, '2027-05-15')
  assert.equal(p.requests[0].status, 'approved'); assert.equal(p.requests[0].response, 'Agreed, new date set.')
  const hist = await get('/api/admin/activity?project_id=10', admin)
  assert.equal(hist.find((a) => a.action === 'changed delivery date' && a.new_value === '2027-05-15').detail, `Approved client request #${req.id}`)

  const made = await post('/api/client/requests', { project_id: 10, kind: 'feature', title: 'Add a shop', body: 'E-commerce' }, acme)
  assert.equal(made.status, 201)
  assert.equal((await patch(`/api/admin/requests/${made.data.id}`, { status: 'rejected', response: 'Out of scope for this phase.' })).status, 200)
  const p2 = await get('/api/client/projects/10', acme)
  assert.equal(p2.due_on, '2027-05-15')
  assert.equal(p2.requests.find((x) => x.id === made.data.id).status, 'rejected')
})

test('clients cannot change projects or read admin data', async () => {
  for (const [m, path, body] of [['PATCH', '/api/admin/projects/10', { progress: 100 }], ['PATCH', '/api/admin/projects/10', { due_on: '2030-01-01' }],
    ['GET', '/api/admin/projects', undefined], ['GET', '/api/admin/activity?project_id=10', undefined], ['GET', '/api/admin/conversations/2', undefined],
    ['POST', '/api/admin/milestones', { project_id: 10, title: 'x' }], ['GET', '/api/admin/requests', undefined]])
    assert.equal((await call(m, path, { cookie: acme, body })).status, 403, `${m} ${path}`)
  assert.equal((await get('/api/client/projects/10', acme)).due_on, '2027-05-15')
  assert.equal((await call('GET', '/api/client/projects/20', { cookie: acme })).status, 404)
  assert.equal((await call('GET', '/api/client/projects/abc', { cookie: acme })).status, 404)
  for (const path of ['/api/client/overview', '/api/client/messages', '/api/client/projects/10'])
    assert.equal((await call('GET', path)).status, 401)
  assert.equal((await call('GET', '/api/client/overview', { cookie: admin })).status, 403)
})

test('messages: one private thread per client, read status, attachments stay inside the thread', async () => {
  assert.equal((await post('/api/client/messages', { body: 'Hello from Acme' }, acme)).status, 201)
  assert.equal((await post('/api/client/messages', { body: '   ' }, acme)).status, 400)
  const conv = await get('/api/admin/conversations', admin)
  assert.equal(conv.find((c) => c.id === 1).unread, 1)
  assert.ok((await notes(admin)).includes('New message from Acme'))
  assert.deepEqual((await get('/api/client/messages', globex)), []) // Globex sees nothing of Acme's thread

  const t = await get('/api/admin/conversations/1', admin)
  assert.equal(t[0].body, 'Hello from Acme')
  assert.equal((await get('/api/admin/conversations', admin)).find((c) => c.id === 1).unread, 0) // admin read it
  assert.ok((await get('/api/client/messages', acme))[0].read_at) // client sees it was read

  const att = (await call('POST', '/api/client/files?name=brief.png', { cookie: acme, raw: png, type: 'image/png' })).data
  const gAtt = (await call('POST', '/api/client/files?name=g.png', { cookie: globex, raw: png, type: 'image/png' })).data
  assert.equal((await post('/api/client/messages', { body: 'Not mine', file_id: gAtt.id }, acme)).status, 400) // cannot attach another client's upload
  assert.equal((await post('/api/client/messages', { body: 'Brief attached', file_id: att.id }, acme)).status, 201)
  assert.equal((await call('GET', `/api/files/${att.id}`, { cookie: admin })).status, 200)
  assert.equal((await call('GET', `/api/files/${att.id}`, { cookie: globex })).status, 404)
  const clientFile = await db.prepare('SELECT project_id, public, client_visible FROM project_files WHERE id = ?').get(att.id)
  assert.deepEqual({ ...clientFile }, { project_id: null, public: 0, client_visible: 0 }) // clients can't publish or attach to projects

  const reply = (await call('POST', '/api/admin/files?name=quote.pdf', { cookie: admin, raw: Buffer.from('%PDF-1.4 test'), type: 'application/pdf' })).data
  assert.equal((await post('/api/admin/conversations/1', { body: 'Quote attached', file_id: reply.id })).status, 201)
  const mine = await get('/api/client/messages', acme)
  assert.equal(mine.at(-1).file_name, 'quote.pdf')
  assert.equal((await call('GET', `/api/files/${reply.id}`, { cookie: acme })).status, 200) // in their thread
  assert.equal((await call('GET', `/api/files/${reply.id}`, { cookie: globex })).status, 404)
  assert.ok((await notes(acme)).includes('New message from VCO'))
  assert.equal((await post('/api/admin/conversations/999', { body: 'x' })).status, 404)
})

test('announcements: audience targeting, withdrawal, never touches project data', async () => {
  const before = await get('/api/admin/projects/10', admin)
  const all = (await post('/api/admin/announcements', { title: 'Office closed 25 Dec', body: 'Back on the 26th.', audience: 'all' })).data
  await post('/api/admin/announcements', { title: 'For Globex only', audience: 'clients', client_ids: [2] })
  await post('/api/admin/announcements', { title: 'Acme site maintenance', audience: 'project', project_id: 10 })
  const titles = async (who) => (await get('/api/client/overview', who)).announcements.map((a) => a.title)
  assert.deepEqual((await titles(acme)).sort(), ['Acme site maintenance', 'Office closed 25 Dec'])
  assert.deepEqual((await titles(globex)).sort(), ['For Globex only', 'Office closed 25 Dec'])
  assert.ok((await notes(globex)).includes('Announcement: For Globex only'))
  assert.ok(!(await notes(acme)).includes('Announcement: For Globex only'))

  await patch(`/api/admin/announcements/${all.id}`, { published: false }) // withdraw
  assert.ok(!(await titles(acme)).includes('Office closed 25 Dec'))
  const afterP = await get('/api/admin/projects/10', admin)
  for (const k of ['status', 'progress', 'due_on', 'start_on']) assert.equal(afterP[k], before[k])
  assert.equal((await post('/api/admin/announcements', { title: 'x', audience: 'clients', client_ids: ['1; DROP'] })).status, 400)
})

test('dashboard stats, deadline reminders, archive hides a project from the client', async () => {
  await db.exec(`INSERT INTO projects (id, client_id, name, status, due_on) VALUES (30, 2, 'Late one', 'development', date('now', '-2 days')),
    (31, 2, 'Soon one', 'testing', date('now', '+2 days')), (32, 2, 'Paused', 'on_hold', date('now', '-9 days'))`)
  const o = await get('/api/admin/overview', admin)
  assert.equal(o.total_clients, 2)
  assert.equal(o.overdue, 1) // on-hold projects are not counted as overdue
  assert.equal(o.on_hold, 1)
  assert.ok(o.due_soon >= 1)
  assert.ok(o.deadlines.some((d) => d.name === 'Late one'))
  await app.sweep(); await app.sweep()
  const adminNotes = await notes(admin)
  assert.equal(adminNotes.filter((t) => t.startsWith('Overdue: Late one')).length, 1) // once per day
  assert.ok(adminNotes.some((t) => t.startsWith('Due soon: Soon one')))

  await patch('/api/admin/projects/31', { archived: true })
  assert.ok(!(await get('/api/client/overview', globex)).projects.some((p) => p.id === 31))
  assert.equal((await call('GET', '/api/client/projects/31', { cookie: globex })).status, 404)
})

test('messaging is rate limited per user', async () => {
  let last
  for (let i = 0; i < 31; i++) last = await post('/api/client/messages', { body: `ping ${i}` }, globex)
  assert.equal(last.status, 429)
})
