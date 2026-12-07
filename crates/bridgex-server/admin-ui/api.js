// Same-origin JSON client for /admin/api. The CSRF token from the session goes out as a header on
// every non-GET request; the browser adds Origin itself. No cookie is ever readable from script.
export const state = { session: null };

let unauthorized = () => {};
export const onUnauthorized = (fn) => { unauthorized = fn; };

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? '?' + s : '';
}

async function send(url, method, body, signal, auth, noTouch) {
  const headers = { Accept: 'application/json' };
  if (noTouch && method === 'GET') headers['X-Bridgex-No-Touch'] = '1';
  if (method !== 'GET') {
    if (state.session) headers['X-CSRF-Token'] = state.session.csrf_token;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
  }
  let res;
  try {
    res = await fetch(url, {
      method, headers, signal, credentials: 'same-origin', cache: 'no-store',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiError(0, 'network', 'Cannot reach the server');
  }
  if (res.status === 204) return null;
  let data = null;
  try { data = await res.json(); } catch (e) { /* non-JSON body */ }
  if (!res.ok) {
    const err = (data && data.error) || {};
    const e = new ApiError(res.status, err.code || 'error', err.message || `Request failed (${res.status})`);
    if (res.status === 401 && auth) unauthorized(e);
    throw e;
  }
  return data;
}

export const api = (method, path, body, opts = {}) => send('/admin/api' + path, method, body, opts.signal, true, opts.noTouch);
export const get = (path, opts) => api('GET', path, undefined, opts);
export const post = (path, body = {}, opts) => api('POST', path, body, opts);
export const put = (path, body, opts) => api('PUT', path, body, opts);
export const patch = (path, body, opts) => api('PATCH', path, body, opts);
export const del = (path, opts) => api('DELETE', path, undefined, opts);

export async function loadSession() {
  try {
    state.session = await send('/admin/api/session', 'GET', undefined, undefined, false);
  } catch (e) {
    state.session = null;
    if (!(e instanceof ApiError) || e.status !== 401) throw e;
  }
  return state.session;
}

export const methods = () => send('/admin/auth/methods', 'GET', undefined, undefined, false);
export const localLogin = (username, password) => send('/admin/auth/local', 'POST', { username, password }, undefined, false);
export const changePassword = (current, next) => send('/admin/auth/password', 'POST', { current, new: next }, undefined, false);
export const logout = () => api('POST', '/logout', undefined);

export const can = (perm) => !!state.session && state.session.permissions.includes(perm);
