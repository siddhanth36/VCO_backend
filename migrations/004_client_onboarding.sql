-- Invitation-only client onboarding: application fields on enquiries, invitation + forced password change + reset on users.
-- Runs with foreign keys OFF (see db.js) so `enquiries` can be rebuilt to widen its status CHECK; every row and id is kept.

/* ---------- enquiries: application fields + 'confirmed' / 'declined' (existing statuses stay valid) ---------- */
CREATE TABLE enquiries_new (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT,
  company TEXT,
  service TEXT,
  budget TEXT,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN
    ('new', 'contacted', 'discussion', 'proposal', 'confirmed', 'declined', 'won', 'lost')),
  notes TEXT,
  follow_up_on TEXT,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO enquiries_new (id, name, email, phone, message, status, notes, follow_up_on, client_id, created_at, updated_at)
  SELECT id, name, email, phone, message, status, notes, follow_up_on, client_id, created_at, updated_at FROM enquiries;
DROP TABLE enquiries;
ALTER TABLE enquiries_new RENAME TO enquiries;
CREATE INDEX enquiries_status ON enquiries(status, created_at);

/* ---------- one client record per email address (logins are already unique in users) ---------- */
CREATE UNIQUE INDEX clients_email ON clients(email COLLATE NOCASE);

/* ---------- users: invitation, forced password change, single-use reset token (only its SHA-256 is stored) ---------- */
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1));
ALTER TABLE users ADD COLUMN invited_at TEXT;          -- last invitation that Resend accepted
ALTER TABLE users ADD COLUMN password_changed_at TEXT;
ALTER TABLE users ADD COLUMN reset_token_hash TEXT;
ALTER TABLE users ADD COLUMN reset_expires_at TEXT;
CREATE UNIQUE INDEX users_reset_token ON users(reset_token_hash);
