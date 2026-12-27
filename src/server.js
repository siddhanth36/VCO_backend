import { createServer } from 'node:http'
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto'
import { createReadStream, mkdirSync, existsSync } from 'node:fs'
import { writeFile, unlink } from 'node:fs/promises'
import { join, basename, resolve } from 'node:path'
import { openDb, dbTarget, hashPassword, verifyPassword } from './db.js'
import { RESOURCES, Bad, clean, cleanEnquiry, cleanRequest, parseRow, email as emailField } from './resources.js'
import { createMailer, invitationEmail, resetEmail } from './mail.js'

const SESSION_DAYS = 7
const SHORT_SESSION_HOURS = 12
const RESET_MINUTES = 30

// Temporary passwords: 16 characters from an alphabet without look-alikes (0/O, 1/l/I), ~79 bits, grouped for reading.
const TEMP_ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const tempPassword = () => Array.from({ length: 4 }, () => Array.from({ length: 4 }, () => TEMP_ALPHABET[randomInt(TEMP_ALPHABET.length)]).join('')).join('-')

// Password rule for passwords people choose (first-login change and reset). Mirrored in admin/src/auth.tsx.
export function passwordProblem(pw, email = '') {
  if (typeof pw !== 'string' || pw.length < 10) return 'Use at least 10 characters'
  if (pw.length > 200) return 'Use at most 200 characters'
  if (!/[a-z]/i.test(pw) || !/[^a-z]/i.test(pw)) return 'Mix letters with numbers or symbols'
  const local = String(email).split('@')[0].toLowerCase()
  if (local.length >= 3 && pw.toLowerCase().includes(local)) return "Don't include your email address"
  return null
}
const sha = (s) => createHash('sha256').update(s).digest('hex')

// Allowed upload types, recognised by their first bytes (the client's Content-Type is never trusted).
const TYPES = [
  ['image/png', 'png', (b) => b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))],
  ['image/jpeg', 'jpg', (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff],
  ['image/webp', 'webp', (b) => b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP'],
  ['image/gif', 'gif', (b) => b.toString('latin1', 0, 4) === 'GIF8'],
  ['image/svg+xml', 'svg', (b) => /^\s*(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*|<!DOCTYPE[^>]*>\s*)*<svg[\s>]/i.test(b.toString('utf8', 0, 2048))],
  ['application/pdf', 'pdf', (b) => b.toString('latin1', 0, 5) === '%PDF-'],
  ['application/zip', 'zip', (b) => b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4],
]
const MIME = Object.fromEntries(TYPES.map(([m, ext]) => [ext, m]))
// Stops an uploaded SVG/PDF from running script if someone opens its URL directly.
const FILE_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox" }

// ponytail: in-memory, per process. Use a shared store (Redis) if the API ever runs on more than one instance.
function limiter(max, windowMs) {
  const hits = new Map()
  return (key) => {
    const now = Date.now()
    const h = (hits.get(key) ?? []).filter((t) => now - t < windowMs)
    h.push(now)
    // drop only expired keys: clearing everything would let a flood of new keys reset every active limit
    if (hits.size > 10_000) for (const [k, v] of hits) if (now - v.at(-1) >= windowMs) hits.delete(k)
    hits.set(key, h)
    return h.length <= max
  }
}

const httpError = (status, message) => Object.assign(new Error(message), { status })

export function createApp({ db, uploadDir, origins = [], secureCookies = false, trustProxy = false, maxUploadMb = 15, mailer = createMailer(), portalUrl = 'http://localhost:5174/portal' }) {
  portalUrl = portalUrl.replace(/\/+$/, '')
  for (const d of ['public', 'private']) mkdirSync(join(uploadDir, d), { recursive: true })
  const enquiryLimit = limiter(5, 10 * 60_000)
  const loginLimit = limiter(10, 15 * 60_000)
  const loginEmailLimit = limiter(20, 15 * 60_000) // per account, whatever the IP: slows distributed guessing of one password
  const messageLimit = limiter(30, 10 * 60_000) // per user
  const requestLimit = limiter(10, 60 * 60_000) // per user
  const clientUploadLimit = limiter(20, 60 * 60_000) // per user
  const inviteLimit = limiter(30, 60 * 60_000) // per admin
  const forgotLimit = limiter(5, 15 * 60_000) // per IP
  const forgotEmailLimit = limiter(3, 60 * 60_000) // per address: at most 3 reset emails an hour, whoever asks
  const resetLimit = limiter(10, 15 * 60_000) // per IP
  const passwordLimit = limiter(10, 15 * 60_000) // per user
  const DUMMY_HASH = 'scrypt$' + '0'.repeat(32) + '$' + '0'.repeat(128) // keeps "no such user" as slow as "wrong password"

  // Audit trail. x = { project_id, old_value, new_value, client_visible }. Clients only ever see action, old/new and time
  // of client_visible rows on their own projects; `detail` (e.g. the internal reason for a deadline change) stays admin-only.
  // Audit and notification rows are `defer`red: inside a request's transaction they are written in one batch right before
  // COMMIT (nothing in the same request reads them back), so they land together with the change they describe, or not at all.
  const text = (v) => (v == null ? null : String(v))
  const log = (user, action, entity, entityId = null, detail = null, x = {}) =>
    db.prepare(`INSERT INTO activity_log (user_id, action, entity, entity_id, detail, project_id, old_value, new_value, client_visible)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).defer(user?.id ?? null, action, entity, entityId, detail, x.project_id ?? null, text(x.old_value), text(x.new_value), x.client_visible ? 1 : 0)

  // In-dashboard notifications (no email service exists in this project). Links are admin/portal hash routes.
  const notifyAdmins = (title, body = null, link = null) =>
    db.prepare(`INSERT INTO notifications (user_id, title, body, link) SELECT id, ?, ?, ? FROM users WHERE role = 'admin' AND active = 1`).defer(title, body, link)
  const notifyClient = (clientId, title, body = null, link = null) => clientId != null &&
    db.prepare(`INSERT INTO notifications (user_id, title, body, link) SELECT id, ?, ?, ? FROM users WHERE role = 'client' AND active = 1 AND client_id = ?`)
      .defer(title, body, link, clientId)

  const OPEN = `archived = 0 AND status NOT IN ('enquiry', 'completed', 'cancelled')` // projects still being delivered
  // What a client may ever read about a project: no budget, internal notes or priority.
  const CLIENT_PROJECT = 'id, name, description, category, status, progress, start_on, due_on, completed_on'
  const projectOf = (id) => db.prepare('SELECT id, name, client_id, due_on, archived FROM projects WHERE id = ?').get(id)
  const TRACKED = { status: 'status', progress: 'progress', start_on: 'start date', due_on: 'delivery date', completed_on: 'completion date' }
  const nice = (k, v) => (v == null ? 'not set' : k === 'progress' ? `${v}%` : k === 'status' ? String(v).replace(/_/g, ' ') : String(v))

  // Side effects of admin edits made through the generic CRUD: audit rows with old -> new values, and client notifications.
  // a = row before, b = row after. Announcements are communication only and never touch project data.
  const HOOKS = {
    projects: {
      async created(p, user) {
        await log(user, 'created project', 'projects', p.id, null, { project_id: p.id, client_visible: 1 })
        if (p.client_id) await notifyClient(p.client_id, `New project: ${p.name}`, null, `/projects/${p.id}`)
      },
      async updated(a, b, user, body) {
        if (b.status === 'completed' && !b.completed_on) {
          await db.prepare(`UPDATE projects SET completed_on = date('now') WHERE id = ?`).run(b.id)
          b = await db.prepare('SELECT * FROM projects WHERE id = ?').get(b.id)
        }
        const said = []
        for (const [k, label] of Object.entries(TRACKED)) {
          if (a[k] === b[k]) continue
          const reason = k === 'due_on' && typeof body?.due_reason === 'string' && body.due_reason.trim() ? body.due_reason.trim().slice(0, 1000) : null
          await log(user, `changed ${label}`, 'projects', b.id, reason, { project_id: b.id, old_value: a[k], new_value: b[k], client_visible: 1 })
          said.push(k === 'progress' ? `progress ${nice(k, b[k])}` : `${label} ${nice(k, b[k])}`)
        }
        if (a.client_id !== b.client_id) {
          await log(user, 'assigned client', 'projects', b.id, null, { project_id: b.id, old_value: a.client_id, new_value: b.client_id })
          if (b.client_id && !b.archived) await notifyClient(b.client_id, `New project: ${b.name}`, null, `/projects/${b.id}`)
        }
        if (a.archived !== b.archived) await log(user, b.archived ? 'archived project' : 'restored project', 'projects', b.id, null, { project_id: b.id })
        if (!b.client_id || b.archived || a.client_id !== b.client_id) return
        if (said.length) await notifyClient(b.client_id, `${b.name}: ${said.join(', ')}`, null, `/projects/${b.id}`)
        if (a.status !== b.status && b.status === 'awaiting_approval') await notifyClient(b.client_id, `Approval requested: ${b.name}`, null, `/projects/${b.id}`)
      },
    },
    milestones: {
      async created(m, user) {
        const p = await projectOf(m.project_id)
        if (m.status === 'done' && !m.completed_on) await db.prepare(`UPDATE milestones SET completed_on = date('now'), progress = 100 WHERE id = ?`).run(m.id)
        await log(user, `added milestone: ${m.title}`, 'milestones', m.id, null, { project_id: p.id, client_visible: m.client_visible })
        if (m.client_visible && !p.archived) await notifyClient(p.client_id, `New milestone on ${p.name}: ${m.title}`, null, `/projects/${p.id}`)
      },
      async updated(a, b, user) {
        const p = await projectOf(b.project_id), link = `/projects/${p.id}`, tell = b.client_visible && !p.archived
        if (b.status === 'done' && !b.completed_on) await db.prepare(`UPDATE milestones SET completed_on = date('now'), progress = 100 WHERE id = ?`).run(b.id)
        if (a.status !== b.status) {
          await log(user, `${b.status === 'done' ? 'completed' : 'changed status of'} milestone: ${b.title}`, 'milestones', b.id, null,
            { project_id: p.id, old_value: a.status, new_value: b.status, client_visible: b.client_visible })
          if (tell) await notifyClient(p.client_id, b.status === 'awaiting_approval' ? `Approval requested: ${b.title}` : b.status === 'done' ? `Milestone completed: ${b.title}` : `${b.title}: ${nice('status', b.status)}`, p.name, link)
        }
        if (a.due_on !== b.due_on) await log(user, `changed milestone date: ${b.title}`, 'milestones', b.id, null, { project_id: p.id, old_value: a.due_on, new_value: b.due_on, client_visible: b.client_visible })
        if (!a.client_visible && b.client_visible && !p.archived) await notifyClient(p.client_id, `New milestone on ${p.name}: ${b.title}`, null, link)
      },
    },
    updates: {
      created: (u, user) => HOOKS.updates.updated({ published: 0 }, u, user),
      async updated(a, b, user) {
        if (a.published || !b.published) return
        await db.prepare(`UPDATE project_updates SET published_at = datetime('now') WHERE id = ?`).run(b.id)
        const p = await projectOf(b.project_id)
        await log(user, `published update: ${b.title}`, 'project_updates', b.id, null, { project_id: p.id, client_visible: 1 })
        if (!p.archived) await notifyClient(p.client_id, `New update on ${p.name}: ${b.title}`, b.body.slice(0, 200) || null, `/projects/${p.id}`)
      },
    },
    requests: {
      // only an approved deadline request changes the official delivery date, and that change is audited like any other
      async updated(a, b, user) {
        if (a.status === b.status) return
        await db.prepare(`UPDATE change_requests SET decided_at = datetime('now'), decided_by = ? WHERE id = ?`).run(user.id, b.id)
        const p = await projectOf(b.project_id)
        await log(user, `${b.status === 'open' ? 'reopened' : b.status} request: ${b.title}`, 'change_requests', b.id, null, { project_id: p.id, old_value: a.status, new_value: b.status, client_visible: 1 })
        await notifyClient(p.client_id, `Your request was ${b.status}: ${b.title}`, b.response, `/projects/${p.id}`)
        if (b.status === 'approved' && b.kind === 'deadline' && b.requested_due_on && b.requested_due_on !== p.due_on) {
          const before = await db.prepare('SELECT * FROM projects WHERE id = ?').get(p.id)
          await db.prepare(`UPDATE projects SET due_on = ?, updated_at = datetime('now') WHERE id = ?`).run(b.requested_due_on, p.id)
          await HOOKS.projects.updated(before, await db.prepare('SELECT * FROM projects WHERE id = ?').get(p.id), user, { due_reason: `Approved client request #${b.id}` })
        }
      },
    },
    announcements: {
      created: (n) => n.published && announce(n),
      updated: (a, b) => !a.published && b.published && announce(b),
    },
  }
  const AUDIENCE = {
    all: ['1', () => []],
    clients: ['client_id IN (SELECT value FROM json_each(?))', (n) => [JSON.stringify(n.client_ids)]],
    project: ['client_id = (SELECT client_id FROM projects WHERE id = ? AND archived = 0)', (n) => [n.project_id]],
  }
  const announce = (n) => {
    const [where, args] = AUDIENCE[n.audience]
    return db.prepare(`INSERT INTO notifications (user_id, title, body, link) SELECT id, ?, ?, '/' FROM users WHERE role = 'client' AND active = 1 AND ${where}`)
      .defer(`Announcement: ${n.title}`, n.body.slice(0, 200) || null, ...args(n))
  }
  // which announcements a client may read: bind (client_id, client_id)
  const ANNOUNCED_TO = `published = 1 AND (audience = 'all'
    OR (audience = 'clients' AND EXISTS (SELECT 1 FROM json_each(client_ids) WHERE value = ?))
    OR (audience = 'project' AND project_id IN (SELECT id FROM projects WHERE client_id = ? AND archived = 0)))`

  // One private thread per client. Reading it marks the other side's messages read.
  const thread = async (clientId, readerIsClient) => {
    await db.prepare(`UPDATE messages SET read_at = datetime('now') WHERE client_id = ? AND from_admin = ? AND read_at IS NULL`).run(clientId, readerIsClient ? 1 : 0)
    return (await db.prepare(`SELECT m.id, m.from_admin, m.body, m.read_at, m.created_at, m.file_id, f.original_name AS file_name, u.name AS sender_name
      FROM messages m LEFT JOIN project_files f ON f.id = m.file_id LEFT JOIN users u ON u.id = m.sender_id
      WHERE m.client_id = ? ORDER BY m.id DESC LIMIT 500`).all(clientId)).reverse()
  }
  const sendMessage = async (clientId, user, body, fromAdmin) => {
    const c = await db.prepare('SELECT id, name FROM clients WHERE id = ?').get(clientId)
    if (!c) throw httpError(404, 'Not found')
    const msg = typeof body?.body === 'string' ? body.body.trim() : ''
    if (!msg || msg.length > 5000) throw new Bad('Message must be 1 to 5000 characters')
    const fileId = body.file_id == null ? null : Number(body.file_id)
    if (fileId != null) { // admins may attach any file; clients only files they uploaded themselves
      const f = Number.isInteger(fileId) && await db.prepare('SELECT uploaded_by FROM project_files WHERE id = ?').get(fileId)
      if (!f || (!fromAdmin && f.uploaded_by !== user.id)) throw new Bad('Attachment not found')
    }
    const { lastInsertRowid: id } = await db.prepare('INSERT INTO messages (client_id, sender_id, from_admin, body, file_id) VALUES (?, ?, ?, ?, ?)')
      .run(c.id, user.id, fromAdmin ? 1 : 0, msg, fileId)
    if (fromAdmin) await notifyClient(c.id, 'New message from VCO', msg.slice(0, 200), '/messages')
    else await notifyAdmins(`New message from ${c.name}`, msg.slice(0, 200), `/messages/${c.id}`)
    return [201, { id }]
  }

  // Admin reminders for deadlines; the server runs this hourly, at most one notification per project per day.
  const sweep = async () => {
    for (const p of await db.prepare(`SELECT name, due_on, due_on < date('now') AS late FROM projects WHERE ${OPEN} AND status != 'on_hold' AND due_on <= date('now', '+3 days')`).all()) {
      const title = p.late ? `Overdue: ${p.name} (was due ${p.due_on})` : `Due soon: ${p.name} (${p.due_on})`
      if (!await db.prepare(`SELECT 1 FROM notifications WHERE title = ? AND created_at >= date('now')`).get(title)) await notifyAdmins(title, null, '/projects')
    }
  }

  const userFor = (token) => token ? db.prepare(`SELECT u.id, u.email, u.name, u.role, u.client_id, u.must_change_password FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > datetime('now') AND u.active = 1`).get(sha(token)) : undefined

  // maxAge null = browser-session cookie (gone when the browser closes); the server-side expiry still applies
  const cookie = (value, maxAge) =>
    `sid=${value}; HttpOnly; Path=/; SameSite=Lax${maxAge == null ? '' : `; Max-Age=${maxAge}`}${secureCookies ? '; Secure' : ''}`

  // Behind our proxy the LAST X-Forwarded-For entry is the one the proxy added; earlier entries are whatever the client sent,
  // so trusting the first one would let anyone pick a fresh "IP" per request and skip every rate limit.
  const ip = (req) => (trustProxy && req.headers['x-forwarded-for']?.split(',').at(-1).trim()) || req.socket.remoteAddress

  /* ---------- handlers ---------- */
  const H = {
    // for the proxy / uptime checks: 200 only when the database answers. Says nothing else about the server.
    async health({ res }) {
      res.setHeader('Cache-Control', 'no-store')
      try { await db.prepare('SELECT 1').get() } catch { throw httpError(503, 'Database unavailable') }
      return { ok: true }
    },
    async submitEnquiry({ req, body }) {
      if (!enquiryLimit(ip(req))) throw httpError(429, 'Too many messages, please try again later.')
      const e = cleanEnquiry(body)
      const { lastInsertRowid: id } = await db.prepare('INSERT INTO enquiries (name, email, phone, company, service, budget, message) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(e.name, e.email, e.phone ?? null, e.company ?? null, e.service ?? null, e.budget ?? null, e.message)
      await log(null, 'create', 'enquiries', id, `New enquiry from ${e.name}`)
      await notifyAdmins(`New enquiry from ${e.name}`, e.message.slice(0, 200), `/enquiries/${id}`)
      return [201, { ok: true }]
    },

    publicPortfolio: async () => (await db.prepare('SELECT id, name, summary, stack, services, url, image FROM portfolio_items WHERE published = 1 ORDER BY sort, id').all())
      .map((row) => parseRow(RESOURCES.portfolio, row)),
    publicLogos: () => db.prepare('SELECT id, name, src FROM logos WHERE published = 1 ORDER BY sort, id').all(),
    publicPricing: async () => (await db.prepare('SELECT id, kind, name, description, price, featured, includes, compare, cta, updated_at FROM pricing_plans WHERE published = 1 ORDER BY sort, id').all())
      .map((row) => parseRow(RESOURCES.pricing, row)),

    async login({ req, res, body }) {
      if (!loginLimit(ip(req))) throw httpError(429, 'Too many attempts, try again later.')
      const email = typeof body?.email === 'string' ? body.email.trim() : ''
      const password = typeof body?.password === 'string' ? body.password : ''
      if (!loginEmailLimit(email.toLowerCase())) throw httpError(429, 'Too many attempts, try again later.')
      const u = await db.prepare('SELECT * FROM users WHERE email = ? AND active = 1').get(email)
      const ok = await verifyPassword(password, u?.password_hash ?? DUMMY_HASH)
      // the Client Login page sends as: 'client'; studio accounts can't sign in there (same answer as a wrong password)
      if (!u || !ok || (body.as === 'client' && u.role !== 'client')) throw httpError(401, 'Wrong email or password')
      const token = randomBytes(32).toString('base64url')
      // "Keep me signed in" unticked (remember: false) = a 12-hour session that also ends when the browser closes.
      // Anything else keeps the existing 7-day session, so the studio sign-in behaves exactly as before.
      const short = body.remember === false
      await db.prepare(`DELETE FROM sessions WHERE expires_at <= datetime('now')`).run()
      await db.prepare(`INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, datetime('now', ?))`)
        .run(sha(token), u.id, short ? `+${SHORT_SESSION_HOURS} hours` : `+${SESSION_DAYS} days`)
      await log(u, 'login', 'users', u.id)
      res.setHeader('Set-Cookie', cookie(token, short ? null : SESSION_DAYS * 86400))
      return { id: u.id, email: u.email, name: u.name, role: u.role, client_id: u.client_id, must_change_password: u.must_change_password }
    },
    async logout({ res, token }) {
      if (token) await db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha(token))
      res.setHeader('Set-Cookie', cookie('', 0))
      return { ok: true }
    },
    me: ({ user }) => user,
    // Account security panel: how many sessions this account has and when this one ends. Nothing about other users.
    session: async ({ user, token }) => {
      const [all, mine] = await Promise.all([
        db.prepare(`SELECT count(*) AS n FROM sessions WHERE user_id = ? AND expires_at > datetime('now')`).get(user.id),
        db.prepare('SELECT expires_at FROM sessions WHERE token_hash = ?').get(sha(token)),
      ])
      return { active_sessions: all.n, expires_at: mine?.expires_at ?? null }
    },
    async logoutOthers({ user, token }) {
      const { changes } = await db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(user.id, sha(token))
      await log(user, 'signed out other sessions', 'users', user.id)
      return { signed_out: changes }
    },

    // Signed-in password change; the only thing (with me/logout) a user with a temporary password may do.
    async changePassword({ user, body, token }) {
      if (!passwordLimit(user.id)) throw httpError(429, 'Too many attempts, try again later.')
      const u = await db.prepare('SELECT id, email, password_hash FROM users WHERE id = ?').get(user.id)
      const current = typeof body?.current_password === 'string' ? body.current_password : ''
      if (!await verifyPassword(current, u.password_hash)) throw new Bad('Your current password is incorrect')
      const next = body?.new_password
      const problem = passwordProblem(next, u.email)
      if (problem) throw new Bad(problem)
      if (next === current) throw new Bad('Choose a new password, not the current one')
      // the old (temporary) password stops working here, and every other session is signed out
      await db.prepare(`UPDATE users SET password_hash = ?, must_change_password = 0, password_changed_at = datetime('now'),
        reset_token_hash = NULL, reset_expires_at = NULL WHERE id = ?`).run(await hashPassword(next), u.id)
      await db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?').run(u.id, sha(token))
      await log(user, 'changed password', 'users', u.id)
      if (user.must_change_password && user.client_id) await notifyAdmins(`${user.name || user.email} activated their portal account`, null, `/clients/${user.client_id}`)
      return { ok: true }
    },

    // Always the same answer, in the same time: the lookup, token and email happen after the response (db.detach),
    // so this never reveals whether an address has an account.
    async forgotPassword({ req, body }) {
      if (!forgotLimit(ip(req))) throw httpError(429, 'Too many requests, try again later.')
      const email = emailField(body?.email, 'email')
      if (!email) throw new Bad('Enter your email address')
      if (forgotEmailLimit(email.toLowerCase())) db.detach(async () => {
        const u = await db.prepare(`SELECT id, name, email FROM users WHERE email = ? AND role = 'client' AND active = 1`).get(email)
        if (!u) return
        const token = randomBytes(32).toString('base64url') // only its SHA-256 is stored; a new request replaces the old token
        await db.prepare(`UPDATE users SET reset_token_hash = ?, reset_expires_at = datetime('now', '+${RESET_MINUTES} minutes') WHERE id = ?`).run(sha(token), u.id)
        // in the URL fragment: never sent to a server, so it can't end up in access logs or Referer headers
        await mailer({ to: u.email, ...resetEmail({ name: u.name, resetUrl: `${portalUrl}/#/reset/${token}`, minutes: RESET_MINUTES }) })
      })
      return { ok: true }
    },
    async resetPassword({ req, body }) {
      if (!resetLimit(ip(req))) throw httpError(429, 'Too many attempts, try again later.')
      const token = typeof body?.token === 'string' ? body.token : ''
      const u = token && await db.prepare(`SELECT id, email, name FROM users WHERE reset_token_hash = ? AND reset_expires_at > datetime('now') AND active = 1`).get(sha(token))
      if (!u) throw new Bad('This reset link is invalid or has expired. Request a new one.')
      const problem = passwordProblem(body.password, u.email)
      if (problem) throw new Bad(problem)
      // single use: the token is cleared in the same statement that sets the password
      const { changes } = await db.prepare(`UPDATE users SET password_hash = ?, must_change_password = 0, password_changed_at = datetime('now'),
        reset_token_hash = NULL, reset_expires_at = NULL WHERE id = ? AND reset_token_hash = ?`).run(await hashPassword(body.password), u.id, sha(token))
      if (!changes) throw new Bad('This reset link is invalid or has expired. Request a new one.')
      await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id)
      await log(u, 'reset password', 'users', u.id)
      return { ok: true }
    },

    // Send (or resend) portal credentials to a client's email. Order matters: the email goes out first, and only once
    // Resend has accepted it is the new password stored. A failed send changes nothing, so the client is never left
    // with a password they never received, and the admin can simply retry.
    async invite({ user, params }) {
      if (!inviteLimit(user.id)) throw httpError(429, 'Too many invitations, try again later.')
      const c = await db.prepare('SELECT id, name, email FROM clients WHERE id = ?').get(Number(params.id))
      if (!c) throw httpError(404, 'Not found')
      if (!c.email) throw new Bad('Add an email address to this client first')
      const login = await db.prepare(`SELECT id, role, client_id, active, invited_at > datetime('now', '-1 minute') AS just_sent FROM users WHERE email = ?`).get(c.email)
      if (login && (login.role !== 'client' || login.client_id !== c.id)) throw httpError(409, 'This email already belongs to another portal account')
      if (login && !login.active) throw httpError(409, 'This portal login is deactivated. Activate it before sending a new invitation.')
      if (login?.just_sent) throw httpError(429, 'An invitation was sent less than a minute ago. Wait a moment before resending.')
      const password = tempPassword()
      const hash = await hashPassword(password)
      await mailer({ to: c.email, ...invitationEmail({ name: c.name, email: c.email, password, loginUrl: `${portalUrl}/#/login` }) })
      if (login) {
        await db.prepare(`UPDATE users SET password_hash = ?, must_change_password = 1, invited_at = datetime('now'), reset_token_hash = NULL, reset_expires_at = NULL WHERE id = ?`).run(hash, login.id)
        await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(login.id) // the previous password and sessions end here
      } else {
        await db.prepare(`INSERT INTO users (email, name, password_hash, role, client_id, must_change_password, invited_at) VALUES (?, ?, ?, 'client', ?, 1, datetime('now'))`)
          .run(c.email, c.name, hash, c.id)
      }
      await log(user, `${login ? 'resent' : 'sent'} portal invitation to ${c.email}`, 'clients', c.id)
      return H.get({ params: { res: 'clients', id: c.id } })
    },

    /* ----- admin ----- */
    overview: async () => {
      const [stats, deadlines, recent] = await Promise.all([db.prepare(`SELECT
        (SELECT count(*) FROM enquiries) AS total_enquiries,
        (SELECT count(*) FROM enquiries WHERE status = 'new') AS new_enquiries,
        (SELECT count(*) FROM clients) AS total_clients,
        (SELECT count(DISTINCT client_id) FROM projects WHERE ${OPEN} AND client_id IS NOT NULL) AS active_clients,
        (SELECT count(*) FROM projects WHERE ${OPEN} AND status != 'on_hold') AS active_projects,
        (SELECT count(*) FROM projects WHERE status = 'completed' AND archived = 0) AS completed_projects,
        (SELECT count(*) FROM projects WHERE status = 'awaiting_approval' AND archived = 0)
          + (SELECT count(*) FROM milestones m JOIN projects p ON p.id = m.project_id WHERE m.status = 'awaiting_approval' AND p.archived = 0) AS awaiting_approval,
        (SELECT count(*) FROM projects WHERE ${OPEN} AND status != 'on_hold' AND due_on BETWEEN date('now') AND date('now', '+14 days')) AS due_soon,
        (SELECT count(*) FROM projects WHERE ${OPEN} AND status != 'on_hold' AND due_on < date('now')) AS overdue,
        (SELECT count(*) FROM projects WHERE status = 'on_hold' AND archived = 0) AS on_hold,
        (SELECT count(*) FROM change_requests WHERE status = 'open') AS open_requests,
        (SELECT count(*) FROM messages WHERE from_admin = 0 AND read_at IS NULL) AS unread_messages,
        (SELECT count(*) FROM invoices WHERE status = 'sent') AS pending_invoices,
        (SELECT coalesce(sum(i.amount - (SELECT coalesce(sum(amount), 0) FROM payments WHERE invoice_id = i.id)), 0)
           FROM invoices i WHERE i.status = 'sent') AS pending_amount`).get(),
      db.prepare(`SELECT p.id, p.name, p.status, p.progress, p.due_on, c.name AS client_name FROM projects p LEFT JOIN clients c ON c.id = p.client_id
        WHERE ${OPEN} AND p.due_on IS NOT NULL ORDER BY p.due_on LIMIT 12`).all(),
      H.activity({ query: new URLSearchParams('limit=10') })])
      return { ...stats, deadlines, recent }
    },
    // ?project_id = one project's full history; ?client_id = everything on that client's projects
    activity: ({ query }) => {
      const pid = Number(query.get('project_id')) || 0, cid = Number(query.get('client_id')) || 0
      const where = pid ? 'WHERE a.project_id = ?' : cid ? `WHERE a.project_id IN (SELECT id FROM projects WHERE client_id = ?) OR (a.entity = 'clients' AND a.entity_id = ?)` : ''
      return db.prepare(`SELECT a.*, u.email AS user_email, p.name AS project_name FROM activity_log a LEFT JOIN users u ON u.id = a.user_id
        LEFT JOIN projects p ON p.id = a.project_id ${where} ORDER BY a.id DESC LIMIT ?`).all(...(pid ? [pid] : cid ? [cid, cid] : []), Math.min(500, Number(query.get('limit')) || 50))
    },
    conversations: () => db.prepare(`SELECT c.id, c.name, c.company,
        (SELECT body FROM messages WHERE client_id = c.id ORDER BY id DESC LIMIT 1) AS last_body,
        (SELECT created_at FROM messages WHERE client_id = c.id ORDER BY id DESC LIMIT 1) AS last_at,
        (SELECT count(*) FROM messages WHERE client_id = c.id AND from_admin = 0 AND read_at IS NULL) AS unread
      FROM clients c ORDER BY last_at IS NULL, last_at DESC, c.name COLLATE NOCASE`).all(),
    adminThread: ({ params }) => thread(Number(params.id), false),
    adminSend: ({ params, body, user }) => sendMessage(Number(params.id), user, body, true),

    listUsers: () => db.prepare('SELECT id, email, name, role, client_id, active, created_at FROM users ORDER BY id').all(),
    async createUser({ user, body }) {
      const email = emailField(body?.email, 'email')
      if (!email) throw new Bad('email is required')
      if (!['admin', 'client'].includes(body?.role)) throw new Bad('role must be admin or client')
      const problem = passwordProblem(body.password, email)
      if (problem) throw new Bad(problem)
      const clientId = body.role === 'client' ? Number(body.client_id) : null
      if (body.role === 'client' && !Number.isInteger(clientId)) throw new Bad('client_id is required for client users')
      const { lastInsertRowid: id } = await db.prepare('INSERT INTO users (email, name, password_hash, role, client_id) VALUES (?, ?, ?, ?, ?)')
        .run(email, String(body.name ?? '').slice(0, 200), await hashPassword(body.password), body.role, clientId)
      await log(user, 'create', 'users', id, `${body.role} ${email}`)
      return [201, await db.prepare('SELECT id, email, name, role, client_id, active, created_at FROM users WHERE id = ?').get(id)]
    },
    async updateUser({ user, params, body }) {
      const id = Number(params.id)
      if (body?.active !== undefined) {
        if (id === user.id && !body.active) throw new Bad("You can't deactivate your own account")
        await db.prepare('UPDATE users SET active = ? WHERE id = ?').run(body.active ? 1 : 0, id)
        if (!body.active) await db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id)
      }
      if (body?.password !== undefined) {
        const problem = passwordProblem(body.password)
        if (problem) throw new Bad(problem)
        await db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await hashPassword(body.password), id)
        await db.prepare('DELETE FROM sessions WHERE user_id = ? AND user_id != ?').run(id, user.id)
      }
      await log(user, 'update', 'users', id)
      return { ok: true }
    },

    listFiles: ({ query }) => {
      const pid = query.get('project_id')
      return pid ? db.prepare('SELECT * FROM project_files WHERE project_id = ? ORDER BY id DESC').all(Number(pid))
        : db.prepare('SELECT * FROM project_files ORDER BY id DESC LIMIT 500').all()
    },
    // Admins: any project file. Clients (POST /api/client/files): private message attachments only, never public or on a project.
    async upload({ req, user, query }) {
      const asClient = user.role === 'client'
      if (asClient && !clientUploadLimit(user.id)) throw httpError(429, 'Too many uploads, please try again later.')
      const buf = await readBody(req, maxUploadMb * 1024 * 1024)
      const type = TYPES.find(([, , test]) => buf.length && test(buf))
      if (!type) throw new Bad('Unsupported file type (allowed: png, jpg, webp, gif, svg, pdf, zip)')
      const isPublic = !asClient && query.get('public') === '1'
      if (isPublic && !type[0].startsWith('image/')) throw new Bad('Only images can be public')
      const projectId = !asClient && query.get('project_id') ? Number(query.get('project_id')) : null
      const visible = !asClient && query.get('client_visible') === '1'
      const description = asClient ? null : (query.get('description') ?? '').trim().slice(0, 500) || null
      const name = basename(query.get('name') || `upload.${type[1]}`).replace(/[^\w.\- ]/g, '_').slice(0, 200)
      const stored = `${randomUUID()}.${type[1]}`
      const path = join(uploadDir, isPublic ? 'public' : 'private', stored)
      await writeFile(path, buf, { flag: 'wx' }) // body already read: the transaction opens only at the INSERT below
      db.onRollback(() => unlink(path).catch(() => {})) // no row -> no orphan file
      const { lastInsertRowid: id } = await db.prepare(`INSERT INTO project_files (project_id, stored_name, original_name, mime, size, public, client_visible, uploaded_by, description)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(projectId, stored, name, type[0], buf.length, isPublic ? 1 : 0, visible ? 1 : 0, user.id, description)
      await log(user, visible ? `shared file: ${name}` : 'upload', 'project_files', id, visible ? null : name, { project_id: projectId, client_visible: visible })
      const p = visible && projectId && await projectOf(projectId)
      if (p && !p.archived) await notifyClient(p.client_id, `New file on ${p.name}: ${name}`, description, `/projects/${p.id}`)
      return [201, { id, url: isPublic ? `/uploads/${stored}` : `/api/files/${id}`, mime: type[0] }]
    },
    async updateFile({ user, params, body }) {
      const f = await db.prepare('SELECT * FROM project_files WHERE id = ?').get(Number(params.id))
      if (!f) throw httpError(404, 'Not found')
      const cv = body?.client_visible, desc = body?.description
      if (cv !== undefined && typeof cv !== 'boolean') throw new Bad('client_visible must be true or false')
      if (desc !== undefined && (typeof desc !== 'string' || desc.length > 500)) throw new Bad('description must be text up to 500 characters')
      if (cv === undefined && desc === undefined) throw new Bad('client_visible must be true or false')
      await db.prepare('UPDATE project_files SET client_visible = coalesce(?, client_visible), description = coalesce(?, description) WHERE id = ?')
        .run(cv === undefined ? null : cv ? 1 : 0, desc === undefined ? null : desc.trim() || null, f.id)
      const shared = cv === true && !f.client_visible
      await log(user, shared ? `shared file: ${f.original_name}` : 'update', 'project_files', f.id, null, { project_id: f.project_id, client_visible: shared })
      const p = shared && f.project_id && await projectOf(f.project_id)
      if (p && !p.archived) await notifyClient(p.client_id, `New file on ${p.name}: ${f.original_name}`, desc ?? f.description, `/projects/${p.id}`)
      return { ok: true }
    },
    async deleteFile({ user, params }) {
      const f = await db.prepare('SELECT * FROM project_files WHERE id = ?').get(Number(params.id))
      if (!f) throw httpError(404, 'Not found')
      await db.prepare('DELETE FROM project_files WHERE id = ?').run(f.id)
      await log(user, 'delete', 'project_files', f.id, f.original_name)
      // only once the row is really gone; a rolled-back delete keeps its file
      await db.afterCommit(() => unlink(join(uploadDir, f.public ? 'public' : 'private', f.stored_name)).catch(() => {}))
      return { ok: true }
    },

    async list({ params, query }) {
      const r = resource(params)
      const where = (r.filters ?? []).filter((k) => query.has(k))
      return (await db.prepare(`SELECT * FROM (${r.view ?? `SELECT * FROM ${r.table}`}) ${where.length ? 'WHERE ' + where.map((k) => `${k} = ?`).join(' AND ') : ''}
        ORDER BY ${r.order} LIMIT 1000`).all(...where.map((k) => (/^\d+$/.test(query.get(k)) ? Number(query.get(k)) : query.get(k))))).map((row) => parseRow(r, row)) // ponytail: no pagination until a list passes 1000
    },
    async get({ params }) {
      const r = resource(params)
      const row = await db.prepare(`SELECT * FROM (${r.view ?? `SELECT * FROM ${r.table}`}) WHERE id = ?`).get(Number(params.id))
      if (!row) throw httpError(404, 'Not found')
      return parseRow(r, row)
    },
    async create({ params, body, user }) {
      const r = resource(params)
      if (r.readOnlyCreate) throw httpError(405, 'Not allowed')
      const d = clean(r, body, true)
      const cols = Object.keys(d)
      const { lastInsertRowid: id } = await db.prepare(`INSERT INTO ${r.table} (${cols}) VALUES (${cols.map(() => '?')})`).run(...Object.values(d))
      await r.after?.(db, d)
      await log(user, 'create', params.res, id, d.name ?? d.title ?? d.number ?? null)
      if (HOOKS[params.res]?.created) await HOOKS[params.res].created(await H.get({ params: { ...params, id } }), user, body)
      return [201, await H.get({ params: { ...params, id } })]
    },
    async update({ params, body, user }) {
      const r = resource(params)
      const d = clean(r, body, false)
      const hook = HOOKS[params.res]?.updated
      const before = hook && await db.prepare(`SELECT * FROM (${r.view ?? `SELECT * FROM ${r.table}`}) WHERE id = ?`).get(Number(params.id))
      const set = Object.keys(d).map((k) => `${k} = ?`).concat(r.touch ? ["updated_at = datetime('now')"] : [])
      const { changes } = await db.prepare(`UPDATE ${r.table} SET ${set} WHERE id = ?`).run(...Object.values(d), Number(params.id))
      if (!changes) throw httpError(404, 'Not found')
      const row = await H.get({ params })
      await r.after?.(db, row)
      await log(user, 'update', params.res, Number(params.id), Object.keys(d).join(', '))
      if (hook) { await hook(parseRow(r, before), row, user, body); return H.get({ params }) }
      return row
    },
    async remove({ params, user }) {
      const r = resource(params)
      const { changes } = await db.prepare(`DELETE FROM ${r.table} WHERE id = ?`).run(Number(params.id))
      if (!changes) throw httpError(404, 'Not found')
      await log(user, 'delete', params.res, Number(params.id))
      return { ok: true }
    },
    async reorder({ params, body, user }) {
      const r = resource(params)
      if (!r.sortable) throw httpError(404, 'Not found')
      if (!Array.isArray(body?.ids) || !body.ids.every(Number.isInteger)) throw new Bad('ids must be a list of ids')
      // one write transaction: every row moves or none does
      await db.batch(body.ids.map((id, i) => ({ sql: `UPDATE ${r.table} SET sort = ? WHERE id = ?`, args: [i, id] })))
      await log(user, 'reorder', params.res)
      return { ok: true }
    },

    /* ----- client portal (every query is scoped by the session's client_id, never by request input) ----- */
    // Explicit column lists only: budget, internal notes, priority, hidden milestones and internal reasons never reach a client.
    clientProjects: ({ user }) => db.prepare(`SELECT ${CLIENT_PROJECT} FROM projects WHERE client_id = ? AND archived = 0 ORDER BY updated_at DESC`).all(user.client_id),
    async clientOverview({ user }) {
      const cid = user.client_id
      const nextMilestone = db.prepare(`SELECT title, due_on, status FROM milestones WHERE project_id = ? AND client_visible = 1 AND status != 'done' ORDER BY sort, id LIMIT 1`)
      const [client, projects, approvals, updates, announcements, unread] = await Promise.all([
        db.prepare('SELECT name, company FROM clients WHERE id = ?').get(cid),
        db.prepare(`SELECT ${CLIENT_PROJECT} FROM projects WHERE client_id = ? AND archived = 0
          ORDER BY status IN ('completed', 'cancelled'), due_on IS NULL, due_on`).all(cid)
          .then((ps) => Promise.all(ps.map(async (p) => ({ ...p, next_milestone: (await nextMilestone.get(p.id)) ?? null })))),
        db.prepare(`SELECT m.id, m.title, m.due_on, p.id AS project_id, p.name AS project_name FROM milestones m JOIN projects p ON p.id = m.project_id
          WHERE p.client_id = ? AND p.archived = 0 AND m.client_visible = 1 AND m.status = 'awaiting_approval' ORDER BY m.due_on`).all(cid),
        db.prepare(`SELECT u.id, u.title, u.body, u.published_at, p.id AS project_id, p.name AS project_name FROM project_updates u JOIN projects p ON p.id = u.project_id
          WHERE p.client_id = ? AND p.archived = 0 AND u.published = 1 ORDER BY u.published_at DESC, u.id DESC LIMIT 6`).all(cid),
        db.prepare(`SELECT id, title, body, created_at FROM announcements WHERE ${ANNOUNCED_TO} ORDER BY created_at DESC, id DESC LIMIT 10`).all(cid, cid),
        db.prepare('SELECT count(*) AS n FROM messages WHERE client_id = ? AND from_admin = 1 AND read_at IS NULL').get(cid),
      ])
      return { client, projects, approvals, updates, announcements, unread_messages: unread.n }
    },
    async clientProject({ user, params }) {
      const p = await db.prepare(`SELECT ${CLIENT_PROJECT} FROM projects WHERE id = ? AND client_id = ? AND archived = 0`).get(Number(params.id), user.client_id)
      if (!p) throw httpError(404, 'Not found') // ownership is checked first; the reads below only run for the caller's own project
      const [milestones, deliverables, updates, files, history, requests] = await Promise.all([
        db.prepare(`SELECT id, title, description, status, start_on, due_on, progress, completed_on, approved_at FROM milestones
          WHERE project_id = ? AND client_visible = 1 ORDER BY sort, id`).all(p.id),
        db.prepare('SELECT id, title, status, due_on FROM tasks WHERE project_id = ? AND is_deliverable = 1').all(p.id),
        db.prepare(`SELECT u.id, u.title, u.body, u.published_at, m.title AS milestone, f.id AS file_id, f.original_name AS file_name FROM project_updates u
          LEFT JOIN milestones m ON m.id = u.milestone_id AND m.client_visible = 1 LEFT JOIN project_files f ON f.id = u.file_id AND f.client_visible = 1
          WHERE u.project_id = ? AND u.published = 1 ORDER BY u.published_at DESC, u.id DESC`).all(p.id),
        db.prepare('SELECT id, original_name, mime, size, description, created_at FROM project_files WHERE project_id = ? AND client_visible = 1 ORDER BY id DESC').all(p.id),
        db.prepare('SELECT id, action, old_value, new_value, created_at FROM activity_log WHERE project_id = ? AND client_visible = 1 ORDER BY id DESC LIMIT 100').all(p.id),
        db.prepare(`SELECT id, kind, title, body, requested_due_on, status, response, created_at, decided_at FROM change_requests
          WHERE project_id = ? ORDER BY id DESC`).all(p.id),
      ])
      return { ...p, milestones, deliverables, updates, files, history, requests }
    },
    // Clients approve a milestone the admin marked as awaiting approval; nothing else about a project is client-writable.
    async clientApprove({ user, params }) {
      const m = await db.prepare(`SELECT m.id, m.title, m.status, m.project_id, p.name AS project_name FROM milestones m JOIN projects p ON p.id = m.project_id
        WHERE m.id = ? AND p.client_id = ? AND p.archived = 0 AND m.client_visible = 1`).get(Number(params.id), user.client_id)
      if (!m) throw httpError(404, 'Not found')
      if (m.status !== 'awaiting_approval') throw httpError(409, 'This milestone is not waiting for approval')
      await db.prepare(`UPDATE milestones SET status = 'done', approved_at = datetime('now'), completed_on = coalesce(completed_on, date('now')), progress = 100 WHERE id = ?`).run(m.id)
      await log(user, `approved milestone: ${m.title}`, 'milestones', m.id, null, { project_id: m.project_id, old_value: 'awaiting_approval', new_value: 'done', client_visible: 1 })
      await notifyAdmins(`${m.project_name}: client approved "${m.title}"`, null, '/projects')
      return { ok: true }
    },
    async clientRequest({ user, body }) {
      if (!requestLimit(user.id)) throw httpError(429, 'Too many requests, please try again later.')
      const r = cleanRequest(body)
      const p = await db.prepare('SELECT id, name FROM projects WHERE id = ? AND client_id = ? AND archived = 0').get(r.project_id, user.client_id)
      if (!p) throw httpError(404, 'Not found')
      const { lastInsertRowid: id } = await db.prepare('INSERT INTO change_requests (project_id, user_id, kind, title, body, requested_due_on) VALUES (?, ?, ?, ?, ?, ?)')
        .run(p.id, user.id, r.kind, r.title, r.body, r.requested_due_on ?? null)
      await log(user, `submitted ${r.kind} request: ${r.title}`, 'change_requests', id, null, { project_id: p.id, client_visible: 1 })
      await notifyAdmins(`New ${r.kind} request on ${p.name}`, r.title, '/requests')
      return [201, { id }]
    },
    clientThread: ({ user }) => thread(user.client_id, true),
    clientSend({ user, body }) {
      if (!messageLimit(user.id)) throw httpError(429, 'Too many messages, please try again later.')
      return sendMessage(user.client_id, user, body, false)
    },
    clientInvoices: ({ user }) => db.prepare(`SELECT * FROM (${RESOURCES.invoices.view}) WHERE client_id = ? AND status != 'draft' ORDER BY created_at DESC`).all(user.client_id),
    notifications: ({ user }) => db.prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 50').all(user.id),
    readNotifications: async ({ user }) => { await db.prepare(`UPDATE notifications SET read_at = datetime('now') WHERE user_id = ? AND read_at IS NULL`).run(user.id); return { ok: true } },

    // Private file download: admins any file; clients only client-visible files on their own (non-archived) projects,
    // files they uploaded themselves, and attachments in their own message thread.
    async download({ user, params, res: out }) {
      const f = await db.prepare('SELECT f.*, p.client_id, p.archived FROM project_files f LEFT JOIN projects p ON p.id = f.project_id WHERE f.id = ?').get(Number(params.id))
      const allowed = f && (user.role === 'admin'
        || (f.client_visible && f.client_id != null && f.client_id === user.client_id && !f.archived)
        || f.uploaded_by === user.id
        || (user.client_id != null && !!await db.prepare('SELECT 1 FROM messages WHERE file_id = ? AND client_id = ?').get(f.id, user.client_id)))
      if (!allowed) throw httpError(404, 'Not found')
      return sendFile(out, join(uploadDir, f.public ? 'public' : 'private', f.stored_name), f.mime,
        { 'Content-Disposition': `attachment; filename="${f.original_name.replace(/"/g, '')}"`, 'Cache-Control': 'private, no-store' })
    },
    publicUpload({ params, res: out }) {
      const m = /^[0-9a-f-]{36}\.([a-z]+)$/.exec(params.name)
      if (!m || !MIME[m[1]]) throw httpError(404, 'Not found')
      return sendFile(out, join(uploadDir, 'public', params.name), MIME[m[1]], { 'Cache-Control': 'public, max-age=31536000, immutable' })
    },
  }

  const resource = (params) => {
    const r = Object.hasOwn(RESOURCES, params.res) && RESOURCES[params.res]
    if (!r) throw httpError(404, 'Not found')
    return r
  }

  // [method, path, who may call it ('admin' | 'client' | 'user' = any signed-in | null = public), handler, raw body?]
  const ROUTES = [
    ['GET', '/api/health', null, H.health],
    ['POST', '/api/enquiries', null, H.submitEnquiry],
    ['GET', '/api/public/portfolio', null, H.publicPortfolio],
    ['GET', '/api/public/logos', null, H.publicLogos],
    ['GET', '/api/public/pricing', null, H.publicPricing],
    ['POST', '/api/auth/login', null, H.login],
    ['POST', '/api/auth/logout', null, H.logout],
    ['GET', '/api/auth/me', 'user', H.me],
    ['POST', '/api/auth/password', 'user', H.changePassword],
    ['GET', '/api/auth/session', 'user', H.session],
    ['POST', '/api/auth/logout-others', 'user', H.logoutOthers],
    ['POST', '/api/auth/forgot', null, H.forgotPassword],
    ['POST', '/api/auth/reset', null, H.resetPassword],
    ['GET', '/api/notifications', 'user', H.notifications],
    ['POST', '/api/notifications/read', 'user', H.readNotifications],
    ['GET', '/api/files/:id', 'user', H.download],
    ['GET', '/uploads/:name', null, H.publicUpload],

    ['GET', '/api/admin/overview', 'admin', H.overview],
    ['GET', '/api/admin/conversations', 'admin', H.conversations],
    ['GET', '/api/admin/conversations/:id', 'admin', H.adminThread],
    ['POST', '/api/admin/conversations/:id', 'admin', H.adminSend],
    ['GET', '/api/admin/activity', 'admin', H.activity],
    ['GET', '/api/admin/users', 'admin', H.listUsers],
    ['POST', '/api/admin/users', 'admin', H.createUser],
    ['PATCH', '/api/admin/users/:id', 'admin', H.updateUser],
    ['GET', '/api/admin/files', 'admin', H.listFiles],
    ['POST', '/api/admin/files', 'admin', H.upload, true],
    ['PATCH', '/api/admin/files/:id', 'admin', H.updateFile],
    ['DELETE', '/api/admin/files/:id', 'admin', H.deleteFile],
    ['POST', '/api/admin/clients/:id/invite', 'admin', H.invite],
    ['POST', '/api/admin/:res/reorder', 'admin', H.reorder],
    ['GET', '/api/admin/:res', 'admin', H.list],
    ['GET', '/api/admin/:res/:id', 'admin', H.get],
    ['POST', '/api/admin/:res', 'admin', H.create],
    ['PATCH', '/api/admin/:res/:id', 'admin', H.update],
    ['DELETE', '/api/admin/:res/:id', 'admin', H.remove],

    ['GET', '/api/client/projects', 'client', H.clientProjects],
    ['GET', '/api/client/projects/:id', 'client', H.clientProject],
    ['GET', '/api/client/invoices', 'client', H.clientInvoices],
    ['GET', '/api/client/overview', 'client', H.clientOverview],
    ['POST', '/api/client/milestones/:id/approve', 'client', H.clientApprove],
    ['POST', '/api/client/requests', 'client', H.clientRequest],
    ['GET', '/api/client/messages', 'client', H.clientThread],
    ['POST', '/api/client/messages', 'client', H.clientSend],
    ['POST', '/api/client/files', 'client', H.upload, true],
  ].map(([method, path, role, fn, raw]) => {
    const keys = []
    const re = new RegExp('^' + path.replace(/:(\w+)/g, (_, k) => (keys.push(k), '([^/]+)')) + '$')
    return { method, re, keys, role, fn, raw }
  })

  return Object.assign(handle, { sweep })
  async function handle(req, res) {
    const origin = req.headers.origin
    const trusted = origin && origins.includes(origin)
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('X-Frame-Options', 'DENY')
    res.setHeader('Referrer-Policy', 'no-referrer')
    res.setHeader('Vary', 'Origin')
    if (secureCookies) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if (trusted) {
      res.setHeader('Access-Control-Allow-Origin', origin)
      res.setHeader('Access-Control-Allow-Credentials', 'true')
    }
    try {
      if (req.method === 'OPTIONS') {
        if (!trusted) throw httpError(403, 'Origin not allowed')
        res.writeHead(204, { 'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '600' })
        return res.end()
      }
      // CSRF: browsers always send Origin on cross-site writes; refuse writes from origins we don't know.
      if (req.method !== 'GET' && origin && !trusted) throw httpError(403, 'Origin not allowed')

      const url = new URL(req.url, 'http://x')
      let route, m
      for (const r of ROUTES) if (r.method === req.method && (m = r.re.exec(url.pathname))) { route = r; break }
      if (!route) throw httpError(404, 'Not found')

      let params
      try { params = Object.fromEntries(route.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])])) } catch { throw new Bad('Malformed URL') }
      const token = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
      const user = route.role ? await userFor(token) : undefined
      if (route.role && !user) throw httpError(401, 'Sign in required')
      if (route.role && route.role !== 'user' && user.role !== route.role) throw httpError(403, 'Not allowed')
      // a temporary password opens nothing but the password-change screen
      if (user?.must_change_password && route.fn !== H.me && route.fn !== H.changePassword) throw httpError(403, 'Change your temporary password to continue')

      let body
      if (!route.raw && ['POST', 'PATCH'].includes(req.method)) {
        if (!/^application\/json/.test(req.headers['content-type'] ?? '')) throw httpError(415, 'Send JSON')
        const raw = await readBody(req, 1024 * 1024)
        try { body = raw.length ? JSON.parse(raw) : {} } catch { throw new Bad('Invalid JSON') }
      }

      // Every write request is one transaction: its change, audit rows and notifications commit together or not at all.
      // The response is sent only after COMMIT. GETs run without one (their only write, marking a thread read, is one statement).
      const ctx = { req, res, params, query: url.searchParams, user, body, token }
      const out = req.method === 'GET' ? await route.fn(ctx) : await db.tx(() => route.fn(ctx))
      if (out === undefined) return // handler streamed the response itself
      const [status, data] = Array.isArray(out) && typeof out[0] === 'number' && out.length === 2 ? out : [200, out]
      if (route.role) res.setHeader('Cache-Control', 'no-store')
      json(res, status, data)
    } catch (e) {
      let status = e.status ?? 500, message = e.message
      if (e.code === 'SQLITE_CONSTRAINT') { // libSQL, local and Turso alike
        status = 409
        message = /FOREIGN KEY/.test(e.message) ? 'This record is linked to something that does not exist or is still in use'
          : /UNIQUE/.test(e.message) ? `Already exists: ${e.message.split(': ').pop()}` : 'Value not allowed'
      }
      if (status === 500) { console.error(e); message = 'Something went wrong' }
      if (!res.headersSent) res.removeHeader('Set-Cookie') // e.g. a login whose transaction rolled back: no cookie for a session that never existed
      if (!res.headersSent) json(res, status, { error: message }, status === 413 ? { Connection: 'close' } : {})
      else res.destroy()
    }
  }
}

function json(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...headers })
  res.end(JSON.stringify(data ?? null))
}

async function readBody(req, limit) {
  if (Number(req.headers['content-length']) > limit) throw httpError(413, 'Too large')
  const chunks = []
  let size = 0
  for await (const c of req) {
    size += c.length
    if (size > limit) throw httpError(413, 'Too large')
    chunks.push(c)
  }
  return Buffer.concat(chunks)
}

function sendFile(res, path, mime, headers) {
  if (!existsSync(path)) throw httpError(404, 'Not found')
  res.writeHead(200, { 'Content-Type': mime, 'Cross-Origin-Resource-Policy': 'cross-origin', ...FILE_HEADERS, ...headers })
  // without an error listener, a file removed after the check (or a disk error) would crash the whole process
  createReadStream(path).on('error', () => res.destroy()).pipe(res)
}

if (import.meta.main) {
  const env = process.env
  const prod = env.NODE_ENV === 'production'
  // Production must name its own origins and portal: the localhost defaults below are for development only.
  if (prod) {
    const missing = ['CORS_ORIGINS', 'CLIENT_PORTAL_URL'].filter((k) => !env[k])
    if (missing.length) throw new Error(`NODE_ENV=production requires ${missing.join(', ')}`)
    if (/localhost|127\.0\.0\.1|http:\/\//.test(env.CORS_ORIGINS + env.CLIENT_PORTAL_URL)) throw new Error('CORS_ORIGINS and CLIENT_PORTAL_URL must be https production URLs when NODE_ENV=production')
  }
  // Turso if TURSO_DATABASE_URL is set, else an explicit DATABASE_PATH, else refuse (see dbTarget). The token is never logged.
  const { target, authToken, label } = dbTarget(env)
  const db = await openDb(target, authToken, { adoptLegacy: env.ADOPT_LEGACY_DB === '1' })
  console.log(`Database: ${label}`)
  // Uploaded files live on this machine's disk, not in the database: this directory must be persistent and backed up.
  const uploadDir = resolve(env.UPLOAD_DIR || './data/uploads')
  console.log(`Uploads: ${uploadDir}`)
  const handler = createApp({
    db,
    uploadDir,
    origins: (env.CORS_ORIGINS || 'http://localhost:5173,http://localhost:5174').split(',').map((s) => s.trim()).filter(Boolean),
    secureCookies: env.COOKIE_SECURE ? env.COOKIE_SECURE === '1' : prod,
    trustProxy: env.TRUST_PROXY === '1',
    maxUploadMb: Number(env.MAX_UPLOAD_MB) || 15,
    mailer: createMailer({ apiKey: env.RESEND_API_KEY, from: env.RESEND_FROM_EMAIL }),
    portalUrl: env.CLIENT_PORTAL_URL || 'http://localhost:5174/portal',
  })
  console.log(`Email: ${env.RESEND_API_KEY && env.RESEND_FROM_EMAIL ? 'Resend configured' : 'not configured (invitations and password resets will fail until RESEND_API_KEY and RESEND_FROM_EMAIL are set)'}`)
  const port = Number(env.PORT) || 8787
  const sweep = () => handler.sweep().catch((e) => console.error('deadline sweep failed:', e.message))
  sweep()
  setInterval(sweep, 60 * 60_000).unref()
  const server = createServer(handler).listen(port, env.HOST || '127.0.0.1', () => console.log(`API on http://${env.HOST || '127.0.0.1'}:${port}`))
  // PM2/systemd stop or restart: finish in-flight requests (and their transactions), close the database, exit.
  const stop = (sig) => {
    console.log(`${sig}: shutting down`)
    server.close(() => { db.close(); process.exit(0) })
    server.closeIdleConnections()
    setTimeout(() => process.exit(1), 10_000).unref()
  }
  process.once('SIGTERM', stop)
  process.once('SIGINT', stop)
}
