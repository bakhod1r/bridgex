// Minimal admin API client for test setup (session cookie + CSRF), independent of the browser.
const crypto = require('node:crypto');

const env = () => ({
  base: process.env.DEMO_BASE,
  super: process.env.DEMO_SUPER_PASSWORD,
});

class Admin {
  constructor(base) { this.base = base; this.jar = new Map(); this.csrf = ''; }

  async raw(method, path, body, extra = {}) {
    const headers = { Origin: this.base, 'Content-Type': 'application/json', ...extra };
    if (this.jar.size) headers.Cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (this.csrf && method !== 'GET') headers['X-CSRF-Token'] = this.csrf;
    const res = await fetch(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    for (const c of res.headers.getSetCookie()) {
      const [kv] = c.split(';');
      const [k, v] = kv.split('=');
      if (/Max-Age=0|expires=Thu, 01 Jan 1970/i.test(c) || v === '') this.jar.delete(k);
      else this.jar.set(k, v);
    }
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (e) { /* no body */ }
    return { status: res.status, json };
  }

  async login(user, password) {
    const r = await this.raw('POST', '/admin/auth/local', { username: user, password });
    if (r.status !== 200) throw new Error(`login ${user}: ${r.status}`);
    await this.refresh();
    return r.json;
  }

  async refresh() {
    const s = await this.raw('GET', '/admin/api/session');
    this.csrf = s.json && s.json.csrf_token;
    return s.json;
  }

  async api(method, path, body) {
    const r = await this.raw(method, '/admin/api' + path, body);
    if (r.status >= 400) throw new Error(`${method} ${path}: ${r.status} ${JSON.stringify(r.json)}`);
    return r.json;
  }
}

async function superAdmin() {
  const a = new Admin(env().base);
  await a.login('super', env().super);
  return a;
}

/** Creates a local user with a temporary password (forced change at first sign-in). */
async function createUser(role, { name } = {}) {
  const admin = await superAdmin();
  const username = name || `e2e${crypto.randomBytes(4).toString('hex')}`;
  const temp = `temp-${crypto.randomBytes(8).toString('hex')}`;
  const r = await admin.api('POST', '/users', { username, role, password: temp });
  return { username, temp, id: r.user.id, admin };
}

module.exports = { Admin, superAdmin, createUser };
