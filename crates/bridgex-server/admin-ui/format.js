// Number, byte, duration and time formatting. Pure functions, no DOM.
const nf = new Intl.NumberFormat('en-US');
const cf = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });

export const num = (n) => (n == null ? '-' : nf.format(n));
export const compact = (n) => (n == null ? '-' : cf.format(n));

export function bytes(n) {
  if (n == null) return '-';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  let v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : 1)) + ' ' + u[i];
}

export function ms(n) {
  if (n == null) return '-';
  if (n >= 1000) return (n / 1000).toFixed(n >= 10000 ? 0 : 1) + ' s';
  return Math.round(n) + ' ms';
}

export function pct(r, digits = 2) {
  return r == null ? '-' : (r * 100).toFixed(digits) + '%';
}

export function span(msec) {
  let s = Math.max(0, Math.floor(msec / 1000));
  const d = Math.floor(s / 86400); s %= 86400;
  const h = Math.floor(s / 3600); s %= 3600;
  const m = Math.floor(s / 60);
  if (d) return `${d} d ${h} h`;
  if (h) return `${h} h ${m} m`;
  if (m) return `${m} m`;
  return `${s} s`;
}

export function ago(ts, now = Date.now()) {
  if (ts == null) return 'never';
  const d = now - ts;
  if (d < 0) return 'in ' + span(-d);
  if (d < 5000) return 'just now';
  return span(d) + ' ago';
}

const p2 = (n) => String(n).padStart(2, '0');
export function time(ts) {
  const d = new Date(ts);
  return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
export function dateTime(ts) {
  if (ts == null) return '-';
  const d = new Date(ts);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${time(ts)}`;
}
export function shortTime(ts, withDate) {
  const d = new Date(ts);
  const t = `${p2(d.getHours())}:${p2(d.getMinutes())}`;
  return withDate ? `${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${t}` : t;
}
