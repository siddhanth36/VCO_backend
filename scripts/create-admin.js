// Creates an admin user, or resets the password of an existing admin with the same email.
// Usage (asks for the password without echoing it):  ADMIN_EMAIL=you@example.com npm run create-admin
// Non-interactive (CI/tests only; the password ends up in the environment): ADMIN_PASSWORD='...' as well.
// Uses the same database as the server (TURSO_DATABASE_URL, else DATABASE_PATH). Refuses to add a SECOND admin account
// unless ADMIN_ALLOW_ANOTHER=1, so a typo in the email cannot silently create a duplicate admin.
import { openDb, dbTarget, hashPassword } from '../src/db.js'
import { EMAIL_RE } from '../src/resources.js'

const env = process.env
const { ADMIN_EMAIL: email, ADMIN_NAME: name = '' } = env
if (!email || !EMAIL_RE.test(email)) { console.error('Set ADMIN_EMAIL to a valid email address.'); process.exit(1) }

// Hidden terminal input: raw mode, no echo, Enter submits, Ctrl+C aborts. Nothing is printed or stored.
function ask(prompt) {
  if (!process.stdin.isTTY) { console.error('No terminal to ask for the password: run this in an interactive terminal.'); process.exit(1) }
  process.stdout.write(prompt)
  process.stdin.setRawMode(true)
  process.stdin.resume()
  return new Promise((done) => {
    let s = ''
    const on = (buf) => {
      for (const ch of buf.toString('utf8')) {
        if (ch === '\u0003') { process.stdout.write('\n'); process.exit(130) }
        if (ch === '\r' || ch === '\n') {
          process.stdin.setRawMode(false); process.stdin.pause(); process.stdin.off('data', on); process.stdout.write('\n')
          return done(s)
        }
        s = ch === '\u007f' || ch === '\b' ? s.slice(0, -1) : s + ch
      }
    }
    process.stdin.on('data', on)
  })
}

const { target, authToken, label } = dbTarget(env)
console.log(`Database: ${label}`)
const db = await openDb(target, authToken, { adoptLegacy: env.ADOPT_LEGACY_DB === '1' })

const existing = await db.prepare(`SELECT email FROM users WHERE role = 'admin'`).all()
const resetting = existing.some((u) => u.email === email)
if (!resetting && existing.length && env.ADMIN_ALLOW_ANOTHER !== '1') {
  console.error(`Refusing: ${existing.length} admin account(s) already exist and ${email} is not one of them.`)
  console.error('To reset an existing admin, use its email. To really add another admin, set ADMIN_ALLOW_ANOTHER=1.')
  process.exit(1)
}

let password = env.ADMIN_PASSWORD
if (!password) {
  password = await ask(`${resetting ? 'New password' : 'Password'} for ${email} (min 10 characters, not shown): `)
  if (password !== await ask('Repeat it: ')) { console.error('The two passwords do not match. Nothing was changed.'); process.exit(1) }
}
if (password.length < 10) { console.error('Password must be at least 10 characters. Nothing was changed.'); process.exit(1) }

await db.prepare(`INSERT INTO users (email, name, password_hash, role) VALUES (?, ?, ?, 'admin')
  ON CONFLICT (email) DO UPDATE SET password_hash = excluded.password_hash, role = 'admin', client_id = NULL, active = 1`)
  .run(email, name, await hashPassword(password))
console.log(resetting ? `Password reset for admin ${email}` : `Admin created: ${email}`)
db.close()
