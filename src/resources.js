// Admin CRUD resources: which table, which fields may be written, and how each is validated.
// Only fields listed here are ever written, so clients can't mass-assign ids, timestamps or roles.

export class Bad extends Error { status = 400 }
const fail = (msg) => { throw new Bad(msg) }

const empty = (v) => v === null || v === undefined || v === ''
const str = (max) => (v, k) => {
  if (empty(v)) return null
  if (typeof v !== 'string') fail(`${k} must be text`)
  v = v.trim()
  if (v.length > max) fail(`${k} must be at most ${max} characters`)
  return v || null
}
export const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/
export const email = (v, k) => { v = str(254)(v, k); if (v && !EMAIL_RE.test(v)) fail(`${k} must be a valid email`); return v }
export const phone = (v, k) => { v = str(40)(v, k); if (v && !/^\+?[\d\s()-]{7,}$/.test(v)) fail(`${k} must be a valid phone number`); return v }
const date = (v, k) => {
  if (empty(v)) return null
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v) || Number.isNaN(Date.parse(v))) fail(`${k} must be a date (YYYY-MM-DD)`)
  return v
}
const int = (min, max) => (v, k) => {
  if (empty(v)) return null
  const n = Number(v)
  if (!Number.isInteger(n) || n < min || n > max) fail(`${k} must be a whole number between ${min} and ${max}`)
  return n
}
const id = int(1, Number.MAX_SAFE_INTEGER)
const bool = (v, k) => { if (![true, false, 0, 1].includes(v)) fail(`${k} must be true or false`); return v ? 1 : 0 }
const oneOf = (...opts) => (v, k) => { if (!opts.includes(v)) fail(`${k} must be one of: ${opts.join(', ')}`); return v }
const ids = (v, k) => {
  if (!Array.isArray(v) || v.length > 500 || !v.every((x) => Number.isInteger(x) && x > 0)) fail(`${k} must be a list of ids`)
  return JSON.stringify([...new Set(v)])
}
const list = (v, k) => {
  if (!Array.isArray(v) || v.length > 50 || v.some((x) => typeof x !== 'string' || x.length > 80)) fail(`${k} must be a list of short texts`)
  return JSON.stringify(v.map((s) => s.trim()).filter(Boolean))
}
// http(s) URL or a site-relative path; never javascript:, data:, or protocol-relative //host
const link = (v, k) => { v = str(500)(v, k); if (v && !/^(https?:\/\/\S+|\/(?!\/)\S*)$/.test(v)) fail(`${k} must be an http(s) URL or a /path`); return v }

// 'confirmed' / 'declined' added for client applications (004); the older 'proposal', 'won', 'lost' stay valid
export const ENQUIRY_STATUS = ['new', 'contacted', 'discussion', 'proposal', 'confirmed', 'declined', 'won', 'lost']
export const PROJECT_STATUS = ['enquiry', 'planning', 'design', 'development', 'testing', 'awaiting_approval', 'revision', 'completed', 'on_hold', 'cancelled']
export const REQUEST_KINDS = ['deadline', 'scope', 'feature', 'revision', 'query']
const MILESTONE_STATUS = ['pending', 'in_progress', 'awaiting_approval', 'done']

const enquiryFields = { name: str(200), email, phone, company: str(200), service: str(100), budget: str(100), message: str(5000) }

export const RESOURCES = {
  enquiries: {
    table: 'enquiries', order: 'created_at DESC', filters: ['status', 'client_id'], touch: true,
    required: ['name', 'email', 'message'],
    fields: { ...enquiryFields, status: oneOf(...ENQUIRY_STATUS), notes: str(10000), follow_up_on: date, client_id: id },
  },
  clients: {
    table: 'clients', order: 'name COLLATE NOCASE', required: ['name'],
    // invite_status: pending = no portal login yet, invited = credentials sent but temporary password not changed yet
    view: `SELECT c.*, u.id AS login_id, u.invited_at, u.password_changed_at,
      CASE WHEN u.id IS NULL THEN 'pending' WHEN u.active = 0 THEN 'disabled' WHEN u.must_change_password = 1 THEN 'invited' ELSE 'active' END AS invite_status
      FROM clients c LEFT JOIN users u ON u.client_id = c.id AND u.role = 'client' AND u.email = c.email COLLATE NOCASE`,
    fields: { name: str(200), company: str(200), email, phone, notes: str(10000) },
  },
  projects: {
    table: 'projects', order: 'archived, updated_at DESC', filters: ['client_id', 'status', 'archived'], touch: true, required: ['name'],
    fields: {
      client_id: id, name: str(200), description: str(10000), category: str(100), status: oneOf(...PROJECT_STATUS),
      priority: oneOf('low', 'normal', 'high', 'urgent'), progress: int(0, 100), start_on: date, due_on: date, completed_on: date,
      budget: int(0, 1e12), internal_notes: str(10000), archived: bool,
    },
  },
  milestones: {
    table: 'milestones', order: 'sort, id', filters: ['project_id'], sortable: true, required: ['project_id', 'title'],
    fields: {
      project_id: id, title: str(200), description: str(5000), status: oneOf(...MILESTONE_STATUS), start_on: date, due_on: date,
      progress: int(0, 100), completed_on: date, client_visible: bool, sort: int(0, 1e6),
    },
  },
  updates: {
    table: 'project_updates', order: 'created_at DESC, id DESC', filters: ['project_id', 'published'], required: ['project_id', 'title'],
    fields: { project_id: id, milestone_id: id, title: str(200), body: str(10000), file_id: id, published: bool },
  },
  // clients create these from the portal; admins only decide on them here
  requests: {
    table: 'change_requests', order: "status = 'open' DESC, created_at DESC", filters: ['status', 'project_id'], touch: true, required: [], readOnlyCreate: true,
    view: 'SELECT r.*, p.name AS project_name, p.client_id, p.due_on AS project_due_on FROM change_requests r JOIN projects p ON p.id = r.project_id',
    fields: { status: oneOf('open', 'approved', 'rejected', 'answered'), response: str(5000) },
  },
  announcements: {
    table: 'announcements', order: 'created_at DESC', touch: true, json: ['client_ids'], required: ['title'],
    fields: { title: str(200), body: str(5000), audience: oneOf('all', 'clients', 'project'), client_ids: ids, project_id: id, published: bool },
  },
  tasks: {
    table: 'tasks', order: 'id', filters: ['project_id', 'milestone_id'], required: ['project_id', 'title'],
    fields: { project_id: id, milestone_id: id, title: str(200), status: oneOf('todo', 'doing', 'done'), is_deliverable: bool, due_on: date },
  },
  portfolio: {
    table: 'portfolio_items', order: 'sort, id', sortable: true, json: ['stack', 'services'], required: ['name'],
    fields: { project_id: id, name: str(200), summary: str(1000), stack: list, services: list, url: link, image: link, published: bool, sort: int(0, 1e6) },
  },
  logos: {
    table: 'logos', order: 'sort, id', sortable: true, required: ['name', 'src'],
    fields: { name: str(100), src: link, published: bool, sort: int(0, 1e6) },
  },
  pricing: {
    table: 'pricing_plans', order: 'sort, id', filters: ['kind'], sortable: true, touch: true, json: ['includes', 'compare'], required: ['name'],
    fields: {
      kind: oneOf('package', 'maintenance'), name: str(100), description: str(1000), price: int(0, 1e12), includes: list, compare: list,
      cta: str(60), featured: bool, published: bool, sort: int(0, 1e6),
    },
  },
  invoices: {
    table: 'invoices', order: 'created_at DESC', filters: ['client_id', 'project_id', 'status'], required: ['client_id', 'number', 'amount'],
    view: 'SELECT i.*, (SELECT coalesce(sum(amount), 0) FROM payments WHERE invoice_id = i.id) AS paid FROM invoices i',
    fields: {
      client_id: id, project_id: id, number: str(50), amount: int(0, 1e12),
      currency: (v, k) => { v = str(3)(v, k); if (v && !/^[A-Z]{3}$/.test(v)) fail(`${k} must be a 3-letter code`); return v },
      status: oneOf('draft', 'sent', 'paid', 'void'), issued_on: date, due_on: date,
    },
  },
  payments: {
    table: 'payments', order: 'paid_on DESC, id DESC', filters: ['invoice_id'], required: ['invoice_id', 'amount', 'paid_on'],
    fields: { invoice_id: id, amount: int(1, 1e12), paid_on: date, method: str(50), reference: str(200) },
    // a fully paid invoice flips to 'paid' (business rule lives here, not in the admin UI)
    after: (db, row) => db.prepare(`UPDATE invoices SET status = 'paid' WHERE id = ? AND status IN ('draft', 'sent')
      AND amount <= (SELECT sum(amount) FROM payments WHERE invoice_id = ?)`).run(row.invoice_id, row.invoice_id),
  },
}

// Validates a request body against a resource. creating = all required fields must be present.
export function clean(r, body, creating) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) fail('Expected a JSON object')
  const out = {}
  for (const [k, v] of Object.entries(body)) if (r.fields[k]) out[k] = r.fields[k](v, k)
  for (const k of r.required) if ((creating || k in out) && out[k] == null) fail(`${k} is required`)
  if (!Object.keys(out).length) fail('Nothing to save')
  return out
}

export const cleanEnquiry = (body) => clean({ fields: enquiryFields, required: ['name', 'email', 'message'] }, body, true)

// Client portal change requests: project ownership is checked by the caller against the session, never trusted from here.
export function cleanRequest(body) {
  const r = clean({ fields: { project_id: id, kind: oneOf(...REQUEST_KINDS), title: str(200), body: str(5000), requested_due_on: date }, required: ['project_id', 'kind', 'title', 'body'] }, body, true)
  if (r.kind === 'deadline' && !r.requested_due_on) fail('requested_due_on is required for a deadline request')
  return r
}

// Parses JSON-array columns for API output.
export const parseRow = (r, row) => {
  if (row && r.json) for (const k of r.json) row[k] = JSON.parse(row[k] ?? '[]')
  return row
}
