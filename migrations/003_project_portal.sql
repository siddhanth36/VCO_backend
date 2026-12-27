-- Project management + client portal. Extends existing tables; new tables only for genuinely new things.
-- Runs with foreign keys OFF (see db.js) so `projects` can be rebuilt to widen its status CHECK; references are verified before commit.

/* ---------- projects: richer statuses + admin-only fields (rebuild keeps every row and id) ---------- */
CREATE TABLE projects_new (
  id INTEGER PRIMARY KEY,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  description TEXT,
  category TEXT,
  status TEXT NOT NULL DEFAULT 'planning' CHECK (status IN
    ('enquiry', 'planning', 'design', 'development', 'testing', 'awaiting_approval', 'revision', 'completed', 'on_hold', 'cancelled')),
  priority TEXT NOT NULL DEFAULT 'normal' CHECK (priority IN ('low', 'normal', 'high', 'urgent')),
  progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100), -- set by the admin, never derived
  start_on TEXT,
  due_on TEXT,          -- expected delivery: what the client portal shows
  completed_on TEXT,    -- actual completion
  budget INTEGER CHECK (budget IS NULL OR budget >= 0), -- admin-only, minor units
  internal_notes TEXT,  -- admin-only
  archived INTEGER NOT NULL DEFAULT 0 CHECK (archived IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO projects_new (id, client_id, name, description, status, progress, start_on, due_on, created_at, updated_at)
  SELECT id, client_id, name, description, CASE status WHEN 'active' THEN 'development' ELSE status END, progress, start_on, due_on, created_at, updated_at
  FROM projects;
DROP TABLE projects;
ALTER TABLE projects_new RENAME TO projects;
CREATE INDEX projects_client ON projects(client_id);
CREATE INDEX projects_status ON projects(status, due_on);

/* ---------- milestones: dates, % complete, client visibility ---------- */
ALTER TABLE milestones ADD COLUMN start_on TEXT;
ALTER TABLE milestones ADD COLUMN progress INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100);
ALTER TABLE milestones ADD COLUMN completed_on TEXT;
ALTER TABLE milestones ADD COLUMN client_visible INTEGER NOT NULL DEFAULT 1 CHECK (client_visible IN (0, 1));

ALTER TABLE project_files ADD COLUMN description TEXT;

/* ---------- activity_log becomes the project audit trail ---------- */
-- client_visible = 1 rows are shown in the client portal (action + old/new + time only; never detail or who).
ALTER TABLE activity_log ADD COLUMN project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE;
ALTER TABLE activity_log ADD COLUMN old_value TEXT;
ALTER TABLE activity_log ADD COLUMN new_value TEXT;
ALTER TABLE activity_log ADD COLUMN client_visible INTEGER NOT NULL DEFAULT 0 CHECK (client_visible IN (0, 1));
CREATE INDEX activity_project ON activity_log(project_id, id);

/* ---------- new structures ---------- */
CREATE TABLE project_updates (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  milestone_id INTEGER REFERENCES milestones(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  file_id INTEGER REFERENCES project_files(id) ON DELETE SET NULL,
  published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
  published_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX updates_project ON project_updates(project_id, published);

-- One private thread per client: only the admins and that client's own logins can read it (enforced in the API).
CREATE TABLE messages (
  id INTEGER PRIMARY KEY,
  client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  sender_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  from_admin INTEGER NOT NULL CHECK (from_admin IN (0, 1)),
  body TEXT NOT NULL,
  file_id INTEGER REFERENCES project_files(id) ON DELETE SET NULL,
  read_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX messages_thread ON messages(client_id, id);

CREATE TABLE change_requests (
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK (kind IN ('deadline', 'scope', 'feature', 'revision', 'query')),
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  requested_due_on TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'approved', 'rejected', 'answered')),
  response TEXT,
  decided_at TEXT,
  decided_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX requests_status ON change_requests(status, created_at);
CREATE INDEX requests_project ON change_requests(project_id);

-- Communication only: never touches projects, milestones or progress.
CREATE TABLE announcements (
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  audience TEXT NOT NULL DEFAULT 'all' CHECK (audience IN ('all', 'clients', 'project')),
  client_ids TEXT NOT NULL DEFAULT '[]', -- JSON array, audience = 'clients'
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE, -- audience = 'project'
  published INTEGER NOT NULL DEFAULT 1 CHECK (published IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
