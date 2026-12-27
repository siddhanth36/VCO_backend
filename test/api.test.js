// End-to-end API checks against a throwaway in-memory database. Run: npm test
import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { openDb, hashPassword } from '../src/db.js'
import { createApp } from '../src/server.js'

const ADMIN_ORIGIN = 'http://admin.test'
let server, base, db, dir

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'vco-'))
  db = await openDb(':memory:')
  const pw = await hashPassword('admin-password-1')
  await db.prepare(`INSERT INTO users (email, password_hash, role) VALUES ('admin@x.test', ?, 'admin')`).run(pw)
  await db.exec(`INSERT INTO clients (id, name) VALUES (1, 'Acme'), (2, 'Globex');
    INSERT INTO projects (id, client_id, name) VALUES (10, 1, 'Acme site'), (20, 2, 'Globex app');
    INSERT INTO invoices (client_id, number, amount, status) VALUES (1, 'A-1', 1000, 'sent'), (2, 'G-1', 5000, 'sent');`)
  for (const [email, cid] of [['acme@x.test', 1], ['globex@x.test', 2]])
    await db.prepare(`INSERT INTO users (email, password_hash, role, client_id) VALUES (?, ?, 'client', ?)`).run(email, await hashPassword('client-password-1'), cid)
  server = createServer(createApp({ db, uploadDir: dir, origins: [ADMIN_ORIGIN] })).listen(0)
  base = `http://127.0.0.1:${server.address().port}`
})
after(() => { server.close(); rmSync(dir, { recursive: true, force: true }) })

const call = async (method, path, { body, cookie, origin, raw, type } = {}) => {
  const headers = {}
  if (cookie) headers.cookie = cookie
  if (origin) headers.origin = origin
  if (body !== undefined || raw) headers['content-type'] = type ?? 'application/json'
  const r = await fetch(base + path, { method, headers, body: raw ?? (body === undefined ? undefined : JSON.stringify(body)) })
  return { status: r.status, data: r.headers.get('content-type')?.includes('json') ? await r.json() : await r.arrayBuffer(), headers: r.headers }
}
const login = async (email, password) => {
  const r = await call('POST', '/api/auth/login', { body: { email, password } })
  assert.equal(r.status, 200, JSON.stringify(r.data))
  return r.headers.get('set-cookie').split(';')[0]
}

test('contact form submission reaches the admin enquiry list', async () => {
  assert.equal((await call('POST', '/api/enquiries', { body: { name: 'A', email: 'bad', message: 'hello there friend' } })).status, 400)
  const ok = await call('POST', '/api/enquiries', { body: { name: 'Asha', email: 'asha@example.com', phone: '+91 98765 43210', message: 'Need a website please' } })
  assert.equal(ok.status, 201)
  const admin = await login('admin@x.test', 'admin-password-1')
  const list = await call('GET', '/api/admin/enquiries', { cookie: admin })
  assert.equal(list.data[0].email, 'asha@example.com')
  assert.equal(list.data[0].status, 'new')
  const upd = await call('PATCH', `/api/admin/enquiries/${list.data[0].id}`, { cookie: admin, origin: ADMIN_ORIGIN, body: { status: 'contacted', follow_up_on: '2027-01-05', notes: 'Called' } })
  assert.equal(upd.data.status, 'contacted')
  assert.equal((await call('PATCH', `/api/admin/enquiries/${list.data[0].id}`, { cookie: admin, body: { status: 'nope' } })).status, 400)
  assert.equal((await call('GET', '/api/admin/overview', { cookie: admin })).data.total_enquiries, 1)
})

test('admin routes reject anonymous users, clients, wrong passwords and foreign origins', async () => {
  assert.equal((await call('GET', '/api/admin/enquiries')).status, 401)
  assert.equal((await call('POST', '/api/auth/login', { body: { email: 'admin@x.test', password: 'wrong-password' } })).status, 401)
  const client = await login('acme@x.test', 'client-password-1')
  assert.equal((await call('GET', '/api/admin/enquiries', { cookie: client })).status, 403)
  const admin = await login('admin@x.test', 'admin-password-1')
  assert.equal((await call('POST', '/api/admin/clients', { cookie: admin, origin: 'http://evil.test', body: { name: 'X' } })).status, 403)
  assert.equal((await call('GET', '/api/admin/sqlite_master', { cookie: admin })).status, 404)
})

test('portfolio and logo changes show on the public endpoints', async () => {
  const admin = await login('admin@x.test', 'admin-password-1')
  const before = (await call('GET', '/api/public/logos')).data.length
  const made = await call('POST', '/api/admin/logos', { cookie: admin, body: { name: 'New Co', src: '/uploads/x.png', published: false } })
  assert.equal(made.status, 201)
  assert.equal((await call('GET', '/api/public/logos')).data.length, before) // unpublished = hidden
  await call('PATCH', `/api/admin/logos/${made.data.id}`, { cookie: admin, body: { published: true } })
  assert.equal((await call('GET', '/api/public/logos')).data.length, before + 1)
  assert.equal((await call('POST', '/api/admin/logos', { cookie: admin, body: { name: 'x', src: 'javascript:alert(1)' } })).status, 400)

  const items = (await call('GET', '/api/admin/portfolio', { cookie: admin })).data
  await call('POST', '/api/admin/portfolio/reorder', { cookie: admin, body: { ids: items.map((i) => i.id).reverse() } })
  const pub = (await call('GET', '/api/public/portfolio')).data
  assert.equal(pub[0].id, items.at(-1).id)
  assert.ok(Array.isArray(pub[0].stack))
  // Linked project: link, persists, unlink; the project and its client are untouched; categories stay free text
  const client = (await call('POST', '/api/admin/clients', { cookie: admin, body: { name: 'Link Co' } })).data
  const legacy = (await call('POST', '/api/admin/projects', { cookie: admin, body: { name: 'Old site', client_id: client.id, category: 'Web app' } })).data // pre-dropdown free text
  const custom = (await call('POST', '/api/admin/projects', { cookie: admin, body: { name: 'Kiosk', category: 'Digital signage' } })).data // "Other" → own value
  const listed = (await call('GET', '/api/admin/projects', { cookie: admin })).data
  assert.ok([legacy.id, custom.id].every((id) => listed.filter((p) => p.id === id).length === 1)) // the dropdown's source: each project once, linked or not

  const item = (await call('POST', '/api/admin/portfolio', { cookie: admin, body: { name: 'Linked item', services: ['Custom Web Applications'] } })).data
  assert.equal(item.project_id, null)
  assert.equal((await call('PATCH', `/api/admin/portfolio/${item.id}`, { cookie: admin, body: { project_id: legacy.id } })).status, 200)
  assert.equal((await call('GET', `/api/admin/portfolio/${item.id}`, { cookie: admin })).data.project_id, legacy.id) // reopened editor sees it
  const after = (await call('GET', `/api/admin/projects/${legacy.id}`, { cookie: admin })).data
  assert.deepEqual([after.client_id, after.category, after.name], [client.id, 'Web app', 'Old site']) // linking never rewrites the project
  assert.deepEqual((await call('GET', `/api/admin/portfolio/${item.id}`, { cookie: admin })).data.services, ['Custom Web Applications'])
  assert.equal((await call('PATCH', `/api/admin/portfolio/${item.id}`, { cookie: admin, body: { project_id: null } })).status, 200) // "—" removes the link
  assert.equal((await call('GET', `/api/admin/portfolio/${item.id}`, { cookie: admin })).data.project_id, null)
  assert.equal((await call('GET', `/api/admin/projects/${custom.id}`, { cookie: admin })).data.category, 'Digital signage')
  assert.equal((await call('PATCH', `/api/admin/projects/${custom.id}`, { cookie: admin, body: { category: 'SaaS Product' } })).data.category, 'SaaS Product')
  assert.notEqual((await call('PATCH', `/api/admin/portfolio/${item.id}`, { cookie: admin, body: { project_id: 999999 } })).status, 200) // no link to a missing project
})

test('pricing: four packages + three optional maintenance plans are public, old categories hidden, admin edits publish', async () => {
  const admin = await login('admin@x.test', 'admin-password-1')
  const pub = (await call('GET', '/api/public/pricing')).data
  const pkgs = pub.filter((p) => p.kind === 'package'), care = pub.filter((p) => p.kind === 'maintenance')
  assert.deepEqual(pkgs.map((p) => [p.name, p.price]), [['Starter', 2999900], ['Professional', 5999900], ['Business / Advanced', 9999900], ['Custom Solutions', null]])
  assert.deepEqual(care.map((p) => [p.name, p.price]), [['Essential', 199900], ['Growth', 499900], ['Priority', 999900]])
  assert.deepEqual(pkgs.filter((p) => p.featured).map((p) => p.name), ['Professional'])
  assert.ok(!pub.some((p) => ['Websites', 'Digital Products', 'AI & SaaS Solutions'].includes(p.name))) // 002 categories hidden, not deleted
  // every package answers every comparison row, and only Business and up include CRM and the client portal
  const row = (p, label) => p.compare.find((l) => l.startsWith(`${label}:`))?.split(': ')[1]
  for (const p of pkgs) assert.equal(p.compare.length, 14)
  assert.deepEqual(pkgs.map((p) => row(p, 'CRM')), ['—', '—', 'Included', 'Advanced'])
  assert.deepEqual(pkgs.map((p) => row(p, 'CMS')), ['—', 'Included', 'Included', 'Custom'])
  assert.ok(!pub.some((p) => /unlimited/i.test([...p.includes, ...p.compare].join(' '))))

  // admin: filter by kind, edit features (commas allowed), hide a maintenance plan, reorder within a kind
  const adminPkgs = (await call('GET', '/api/admin/pricing?kind=package', { cookie: admin })).data
  assert.equal(adminPkgs.length, 7) // 4 new + 3 hidden old categories
  await db.exec(`UPDATE pricing_plans SET updated_at = '2000-01-01 00:00:00' WHERE id = ${pkgs[0].id}`)
  const r = await call('PATCH', `/api/admin/pricing/${pkgs[0].id}`, { cookie: admin, body: { name: 'Launch', price: 3499900, includes: ['Up to 5 pages, responsive', 'Basic SEO setup'], featured: true, cta: 'Start' } })
  assert.equal(r.status, 200)
  assert.notEqual(r.data.updated_at, '2000-01-01 00:00:00')
  await call('PATCH', `/api/admin/pricing/${care[1].id}`, { cookie: admin, body: { published: false } })
  const after = (await call('GET', '/api/public/pricing')).data
  assert.deepEqual(after.find((p) => p.id === pkgs[0].id).includes, ['Up to 5 pages, responsive', 'Basic SEO setup'])
  assert.equal(after.find((p) => p.id === pkgs[0].id).price, 3499900)
  assert.deepEqual(after.filter((p) => p.kind === 'maintenance').map((p) => p.name), ['Essential', 'Priority'])
  const ids = care.map((p) => p.id).reverse()
  assert.equal((await call('POST', '/api/admin/pricing/reorder', { cookie: admin, body: { ids } })).status, 200)
  assert.deepEqual((await call('GET', '/api/admin/pricing?kind=maintenance', { cookie: admin })).data.map((p) => p.id), ids)

  assert.equal((await call('PATCH', `/api/admin/pricing/${pkgs[1].id}`, { cookie: admin, body: { kind: 'subscription' } })).status, 400)
  assert.equal((await call('PATCH', `/api/admin/pricing/${pkgs[1].id}`, { cookie: admin, body: { price: -1 } })).status, 400)
  assert.equal((await call('GET', '/api/admin/pricing')).status, 401) // editor stays behind admin auth
  assert.equal((await call('POST', '/api/admin/pricing', { cookie: admin, origin: 'http://evil.test', body: { name: 'x' } })).status, 403)
  const made = await call('POST', '/api/admin/pricing', { cookie: admin, body: { kind: 'maintenance', name: 'Retainer', price: 500000, includes: ['Support'], published: false, sort: 99 } })
  assert.equal(made.status, 201)
  assert.ok(!(await call('GET', '/api/public/pricing')).data.some((p) => p.name === 'Retainer')) // drafts stay private
  await call('PATCH', `/api/admin/pricing/${made.data.id}`, { cookie: admin, body: { published: true } })
  assert.deepEqual((await call('GET', '/api/public/pricing')).data.at(-1).includes, ['Support'])
})

test('clients only ever see their own projects, invoices and files', async () => {
  const admin = await login('admin@x.test', 'admin-password-1')
  const png = Buffer.from('89504e470d0a1a0a0000', 'hex')
  const globexFile = await call('POST', '/api/admin/files?project_id=20&client_visible=1&name=spec.png', { cookie: admin, raw: png, type: 'image/png' })
  assert.equal(globexFile.status, 201)
  const notImage = await call('POST', '/api/admin/files?public=1', { cookie: admin, raw: Buffer.from('<script>alert(1)</script>'), type: 'image/png' })
  assert.equal(notImage.status, 400)

  const acme = await login('acme@x.test', 'client-password-1')
  const projects = (await call('GET', '/api/client/projects', { cookie: acme })).data
  assert.deepEqual(projects.map((p) => p.id), [10])
  assert.equal((await call('GET', '/api/client/projects/20', { cookie: acme })).status, 404)
  assert.deepEqual((await call('GET', '/api/client/invoices', { cookie: acme })).data.map((i) => i.number), ['A-1'])
  assert.equal((await call('GET', `/api/files/${globexFile.data.id}`, { cookie: acme })).status, 404)

  const globex = await login('globex@x.test', 'client-password-1')
  assert.equal((await call('GET', `/api/files/${globexFile.data.id}`, { cookie: globex })).status, 200)
  assert.equal((await call('GET', '/api/client/projects/20', { cookie: globex })).data.files.length, 1)
})

test('recording a full payment marks the invoice paid', async () => {
  const admin = await login('admin@x.test', 'admin-password-1')
  const inv = (await call('GET', '/api/admin/invoices?status=sent', { cookie: admin })).data.find((i) => i.number === 'A-1')
  await call('POST', '/api/admin/payments', { cookie: admin, body: { invoice_id: inv.id, amount: 1000, paid_on: '2026-12-01' } })
  const after = (await call('GET', `/api/admin/invoices/${inv.id}`, { cookie: admin })).data
  assert.equal(after.status, 'paid')
  assert.equal(after.paid, 1000)
})
