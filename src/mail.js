// Transactional email through the Resend REST API (https://resend.com/docs/api-reference/emails/send-email).
// Server-side only: the API key and sender come from the backend environment and never reach a browser.
// Nothing here logs a message body, so temporary passwords and reset links never land in logs.
import { randomUUID } from 'node:crypto'

export class MailError extends Error { status = 502 }

// Returns send({ to, subject, html, text }) -> Resend's email id. Throws MailError when the email was not accepted.
// A 429/5xx/network failure is retried once with the same Idempotency-Key, so a retry can never send the email twice.
export function createMailer({ apiKey, from, fetchImpl = fetch, retryDelayMs = 800 } = {}) {
  return async function send({ to, subject, html, text }) {
    if (!apiKey || !from) throw Object.assign(new MailError('Email is not configured on the server (RESEND_API_KEY, RESEND_FROM_EMAIL)'), { status: 503 })
    const key = randomUUID()
    let last
    for (let attempt = 0; attempt < 2; attempt++) {
      if (attempt) await new Promise((r) => setTimeout(r, retryDelayMs))
      try {
        const r = await fetchImpl('https://api.resend.com/emails', {
          method: 'POST',
          headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json', 'Idempotency-Key': key },
          body: JSON.stringify({ from, to: [to], subject, html, text }),
          signal: AbortSignal.timeout(10_000),
        })
        const data = await r.json().catch(() => ({}))
        if (r.ok && data.id) return data.id
        last = new MailError(`Email provider refused the message (${r.status}${data.message ? `: ${data.message}` : ''})`)
        if (r.status !== 429 && r.status < 500) break // a 4xx won't succeed on retry (bad sender domain, invalid address…)
      } catch (e) {
        last = new MailError(`Could not reach the email provider (${e.name === 'TimeoutError' ? 'timed out' : 'network error'})`)
      }
    }
    throw last
  }
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])

// One layout for every VCO email: the site's off-white paper, ink text, VCO orange accent. Inline styles only (email clients).
function layout({ preheader, heading, body }) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(heading)}</title></head>
<body style="margin:0;padding:0;background:#f3f5f9;font-family:Inter,-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#171717">
<span style="display:none;max-height:0;overflow:hidden;opacity:0">${esc(preheader)}</span>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f5f9;padding:32px 16px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px">
<tr><td style="padding:0 4px 20px;font-size:22px;font-weight:700;letter-spacing:-0.02em;color:#171717">VCO<span style="color:#E8590C">.</span></td></tr>
<tr><td style="background:#ffffff;border:1px solid #e3e7ee;border-radius:20px;padding:36px 32px">
<h1 style="margin:0 0 16px;font-size:24px;line-height:1.25;font-weight:600;letter-spacing:-0.01em;color:#171717">${heading}</h1>
${body}
</td></tr>
<tr><td style="padding:20px 4px 0;font-size:12px;line-height:1.6;color:#6f6f6f">VCO · Websites, digital products and AI solutions · Mysuru, India<br>You received this email because VCO set up or secured a client portal account for this address.</td></tr>
</table></td></tr></table></body></html>`
}
const p = (html) => `<p style="margin:0 0 16px;font-size:15px;line-height:1.65;color:#3d3d3d">${html}</p>`
const button = (href, label) => `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:8px 0 24px"><tr><td style="border-radius:999px;background:#171717">
<a href="${esc(href)}" style="display:inline-block;padding:13px 26px;font-size:15px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:999px">${esc(label)} &rarr;</a></td></tr></table>`
const notice = (html) => `<p style="margin:24px 0 0;padding:14px 16px;background:#fff4ec;border-radius:12px;font-size:13px;line-height:1.6;color:#8a3a07">${html}</p>`

export function invitationEmail({ name, email, password, loginUrl }) {
  const first = String(name ?? '').trim().split(/\s+/)[0] || 'there'
  const html = layout({
    preheader: 'Your VCO client portal account is ready.',
    heading: 'Your client portal is ready',
    body: p(`Hi ${esc(first)},`)
      + p('We\'ve created your VCO client portal account. It\'s where you\'ll follow your project\'s progress, review and approve milestones, share files and message the team.')
      + `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:8px 0 24px;background:#f3f5f9;border-radius:14px"><tr><td style="padding:18px 20px;font-size:14px;line-height:1.7;color:#3d3d3d">
<span style="font-size:12px;color:#6f6f6f">Email</span><br><b style="color:#171717">${esc(email)}</b><br>
<span style="font-size:12px;color:#6f6f6f">Temporary password</span><br><b style="font-family:'JetBrains Mono',Menlo,Consolas,monospace;font-size:16px;letter-spacing:0.04em;color:#171717">${esc(password)}</b>
</td></tr></table>`
      + button(loginUrl, 'Sign in to your portal')
      + p('When you sign in for the first time, you\'ll be asked to choose a new password. The temporary password stops working as soon as you do.')
      + notice('<b>Keep these details private.</b> VCO will never ask for your password by email, phone or chat. If you didn\'t expect this email, reply to let us know.'),
  })
  const text = `Hi ${first},

We've created your VCO client portal account.

Sign in: ${loginUrl}
Email: ${email}
Temporary password: ${password}

When you sign in for the first time, you'll be asked to choose a new password. The temporary password stops working as soon as you do.

Keep these details private. VCO will never ask for your password by email, phone or chat.`
  return { subject: 'Your VCO client portal account', html, text }
}

export function resetEmail({ name, resetUrl, minutes }) {
  const first = String(name ?? '').trim().split(/\s+/)[0] || 'there'
  const html = layout({
    preheader: 'Reset your VCO client portal password.',
    heading: 'Reset your password',
    body: p(`Hi ${esc(first)},`)
      + p('We received a request to reset the password for your VCO client portal account. Use the button below to choose a new one.')
      + button(resetUrl, 'Choose a new password')
      + p(`This link works once and expires in ${minutes} minutes.`)
      + notice('If you didn\'t ask for this, you can ignore this email. Your password stays the same.'),
  })
  const text = `Hi ${first},

We received a request to reset the password for your VCO client portal account.

Choose a new password: ${resetUrl}

This link works once and expires in ${minutes} minutes. If you didn't ask for this, you can ignore this email.`
  return { subject: 'Reset your VCO portal password', html, text }
}
