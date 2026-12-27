-- Money is stored as integer minor units (paise/cents). Dates are ISO strings (YYYY-MM-DD), timestamps ISO datetime.

CREATE TABLE clients (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  company TEXT,
  email TEXT,
  phone TEXT,
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One table for every login. Admins have no client_id; client users belong to exactly one client.
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'client')),
  client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK ((role = 'client') = (client_id IS NOT NULL))
);
CREATE INDEX users_client ON users(client_id);

-- Only the SHA-256 of the session token is stored, so a leaked DB can't be replayed as sessions.
CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE enquiries (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'contacted', 'discussion', 'proposal', 'won', 'lost')),
  notes TEXT,
  follow_up_on TEXT,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX enquiries_status ON enquiries(status, created_at);

CREATE TABLE projects (
  id INTEGER PRIMARY KEY,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'planning' CHECK (status IN ('planning', 'active', 'on_hold', 'completed', 'cancelled')),
  progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
  start_on TEXT,
  due_on TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX projects_client ON projects(client_id);
CREATE INDEX projects_status ON projects(status);

CREATE TABLE milestones (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'awaiting_approval', 'done')),
  due_on TEXT,
  approved_at TEXT,
  sort INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX milestones_project ON milestones(project_id, sort);

-- Deliverables are tasks with is_deliverable = 1; their files live in project_files.
CREATE TABLE tasks (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  milestone_id INTEGER REFERENCES milestones(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'doing', 'done')),
  is_deliverable INTEGER NOT NULL DEFAULT 0 CHECK (is_deliverable IN (0, 1)),
  due_on TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX tasks_project ON tasks(project_id);

-- Public website content. Kept apart from projects: client projects are private by default.
CREATE TABLE portfolio_items (
  id INTEGER PRIMARY KEY,
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  stack TEXT NOT NULL DEFAULT '[]',     -- JSON array of strings
  services TEXT NOT NULL DEFAULT '[]',  -- JSON array of service names shown on the site
  url TEXT,
  image TEXT,
  published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
  sort INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX portfolio_public ON portfolio_items(published, sort);

CREATE TABLE logos (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  src TEXT NOT NULL,
  published INTEGER NOT NULL DEFAULT 1 CHECK (published IN (0, 1)),
  sort INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX logos_public ON logos(published, sort);

CREATE TABLE invoices (
  id INTEGER PRIMARY KEY,
  client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  number TEXT NOT NULL UNIQUE,
  amount INTEGER NOT NULL CHECK (amount >= 0),
  currency TEXT NOT NULL DEFAULT 'INR',
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'sent', 'paid', 'void')),
  issued_on TEXT,
  due_on TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX invoices_client ON invoices(client_id);

CREATE TABLE payments (
  id INTEGER PRIMARY KEY,
  invoice_id INTEGER NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
  amount INTEGER NOT NULL CHECK (amount > 0),
  paid_on TEXT NOT NULL,
  method TEXT,
  reference TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX payments_invoice ON payments(invoice_id);

-- Uploaded files. public = 1 → served at /uploads/<stored_name> (logos, portfolio images);
-- public = 0 → only via /api/files/:id after a permission check.
CREATE TABLE project_files (
  id INTEGER PRIMARY KEY,
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
  stored_name TEXT NOT NULL UNIQUE,
  original_name TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  public INTEGER NOT NULL DEFAULT 0 CHECK (public IN (0, 1)),
  client_visible INTEGER NOT NULL DEFAULT 0 CHECK (client_visible IN (0, 1)),
  uploaded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX files_project ON project_files(project_id);

CREATE TABLE notifications (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  body TEXT,
  link TEXT,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX notifications_user ON notifications(user_id, read_at);

CREATE TABLE activity_log (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  entity TEXT NOT NULL,
  entity_id INTEGER,
  detail TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX activity_recent ON activity_log(created_at);

-- Seed the public site's current content so nothing disappears when it switches to the API.
INSERT INTO logos (name, src, published, sort) VALUES
  ('LinkEye', '/logos/linkeye.svg', 1, 0),
  ('DTales Tech', '/logos/dtales.png', 1, 1);

INSERT INTO portfolio_items (name, summary, stack, services, url, image, published, sort) VALUES
  ('Shanthala Vidya Peetha',
   'School management platform: public site, admin panel and API, developed and migrated to a new stack.',
   '["Next.js","React","TypeScript","Tailwind CSS","Express","PostgreSQL","Supabase"]',
   '["Custom Web Applications","Backend & System Integrations"]', NULL, NULL, 1, 0),
  ('LinkEye Documentation Portal',
   'Documentation portal with a Markdown content pipeline and an authenticated API for managing docs.',
   '["React","Vite","Tailwind CSS","Express","Supabase","JWT"]',
   '["Website Design & Development","Custom Web Applications","Backend & System Integrations"]', NULL, '/logos/linkeye.svg', 1, 1),
  ('INDUSTRIX AI', 'AI-powered RAG project.', '[]', '["AI Solutions & Intelligent Assistants"]', NULL, NULL, 1, 2);
