// Hash routing: #/users/12?x=y. A deep link such as /admin/users/12 (served the shell by the
// server) is rewritten to /admin/#/users/12 on boot.
export function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [path, q] = raw.split('?');
  const parts = path.split('/').filter(Boolean).map((s) => decodeURIComponent(s));
  return { name: parts[0] || '', params: parts.slice(1), query: Object.fromEntries(new URLSearchParams(q || '')) };
}

export const href = (...parts) => '#/' + parts.map((p) => encodeURIComponent(p)).join('/');
export const navigate = (...parts) => { location.hash = href(...parts); };

/** Keep the query string of the current route in the URL without adding history entries. */
export function replaceQuery(obj) {
  const { name, params } = parseHash();
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) if (v) q.set(k, v);
  const s = q.toString();
  history.replaceState(null, '', href(name, ...params) + (s ? '?' + s : ''));
}

export function adoptPathDeepLink() {
  const m = /^\/admin\/(.+?)\/?$/.exec(location.pathname);
  if (m && !m[1].startsWith('assets/') && !location.hash) {
    history.replaceState(null, '', '/admin/#/' + m[1]);
  }
}

let handler = null;
addEventListener('hashchange', () => { if (handler) handler(parseHash()); });

/** Stop routing (signed-out screens must not react to hash changes). */
export const stopRouter = () => { handler = null; };

/** Install the (single) route handler and run it for the current URL. */
export function startRouter(onChange) {
  adoptPathDeepLink();
  handler = onChange;
  onChange(parseHash());
}
