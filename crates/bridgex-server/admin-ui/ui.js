// DOM helpers. Every dynamic string is added as a text node or a validated attribute value; there
// is no HTML-string sink anywhere, so data from the API can never become markup.
const SVG = 'http://www.w3.org/2000/svg';
let uid = 0;
export const nextId = (p = 'id') => `${p}-${++uid}`;

/** h('div', {class:'x', onclick: fn}, 'text', childNode, [more]) */
export function h(tag, attrs, ...kids) {
  const svg = tag.startsWith('svg:');
  const el = svg ? document.createElementNS(SVG, tag.slice(4)) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) {
      if (typeof v === 'function') el.addEventListener(k.slice(2), v);
    } else if (k === 'class') {
      el.setAttribute('class', v);
    } else {
      el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  add(el, kids);
  return el;
}

function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

export function icon(name) {
  const s = h('svg:svg', { class: 'ic', 'aria-hidden': 'true', focusable: 'false' });
  const u = document.createElementNS(SVG, 'use');
  u.setAttribute('href', '#i-' + name);
  s.append(u);
  return s;
}

export const announce = (msg) => {
  const r = document.getElementById('live-region');
  if (!r) return;
  r.textContent = '';
  setTimeout(() => { r.textContent = msg; }, 50);
};

export function toast(message, kind = 'info') {
  const box = document.getElementById('toasts');
  const t = h('div', { class: 'toast ' + kind, role: kind === 'bad' ? 'alert' : undefined },
    h('span', {}, message),
    h('button', { class: 'linkbtn', type: 'button', 'aria-label': 'Dismiss', onclick: () => t.remove() }, 'x'));
  box.append(t);
  setTimeout(() => t.remove(), kind === 'bad' ? 9000 : 5000);
}

export const errText = (e) => (e && e.message) || 'Something went wrong';

// ------------------------------------------------------------------ dialogs

/**
 * Modal dialog on the native <dialog> element: focus is trapped (everything else is inert),
 * Esc closes, aria-modal semantics are built in, and focus returns to the opener on close.
 * actions: [{label, kind, close, onClick(dlg)}]; onClick may be async and throw to show an error.
 */
export function modal({ title, body, actions = [], wide = false, onClose }) {
  const opener = document.activeElement;
  const tid = nextId('dlg-t');
  const err = h('p', { class: 'ferr', role: 'alert' });
  const acts = h('div', { class: 'acts' });
  const dlg = h('dialog', { class: wide ? 'wide' : '', 'aria-labelledby': tid, 'aria-modal': 'true' },
    h('h3', { id: tid }, title), body, err, acts);
  const api = {
    el: dlg,
    close: () => dlg.close(),
    error: (m) => { err.textContent = m || ''; },
  };
  for (const a of actions) {
    const b = h('button', { class: 'btn ' + (a.kind || ''), type: 'button' }, a.label);
    b.addEventListener('click', async () => {
      if (a.onClick) {
        b.disabled = true;
        api.error('');
        try { if ((await a.onClick(api)) === false) return; } catch (e) { api.error(errText(e)); return; } finally { b.disabled = false; }
      }
      if (a.close !== false) api.close();
    });
    if (a.autofocus) b.setAttribute('autofocus', '');
    acts.append(b);
  }
  // Keep Tab inside the dialog: wrap from the last control to the first and back.
  dlg.addEventListener('keydown', (ev) => {
    if (ev.key !== 'Tab') return;
    const items = [...dlg.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])')]
      .filter((el) => !el.disabled && el.getClientRects().length > 0);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (ev.shiftKey && (document.activeElement === first || document.activeElement === dlg)) { ev.preventDefault(); last.focus(); }
    else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
  });
  dlg.addEventListener('close', () => {
    dlg.remove();
    if (opener && opener.isConnected && opener.focus) opener.focus();
    if (onClose) onClose();
  });
  document.body.append(dlg);
  dlg.showModal();
  return api;
}

export function confirmDialog({ title, text, label = 'Confirm', kind = 'solid-danger', onConfirm, extra }) {
  return modal({
    title,
    body: h('div', {}, h('p', {}, text), extra),
    actions: [
      { label: 'Cancel', autofocus: true },
      { label, kind, onClick: onConfirm },
    ],
  });
}

// ------------------------------------------------------------------ forms

export function field(label, input, hint) {
  if (!input.id) input.id = nextId('f');
  return h('div', { class: 'fld' },
    h('label', { for: input.id }, label), input, hint ? h('small', {}, hint) : null);
}

export const textInput = (attrs = {}) => h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', ...attrs });

export function select(options, value, attrs = {}) {
  const s = h('select', { class: 'sel', ...attrs },
    options.map(([v, l]) => h('option', { value: v }, l)));
  s.value = value;
  return s;
}

/** Row of toggle buttons (aria-pressed); returns {el, value()}. */
export function chips(label, options, value, onChange) {
  let cur = value;
  const el = h('div', { class: 'chips', role: 'group', 'aria-label': label });
  const btns = options.map(([v, l]) => {
    const b = h('button', { type: 'button', 'aria-pressed': String(v === cur) }, l);
    b.addEventListener('click', () => {
      cur = v;
      btns.forEach((x, i) => x.setAttribute('aria-pressed', String(options[i][0] === cur)));
      onChange(v);
    });
    return b;
  });
  el.append(...btns);
  return { el, value: () => cur };
}

// ------------------------------------------------------------------ states and layout

export const skeleton = (n = 5) => h('div', { class: 'skel', role: 'status', 'aria-label': 'Loading' }, Array.from({ length: n }, () => h('span')));

export const empty = (title, text) => h('div', { class: 'empty' }, h('b', {}, title), text);

export function errorBox(e, retry) {
  return h('div', { class: 'errbox', role: 'alert' },
    icon('alert'), h('span', {}, errText(e)),
    retry ? h('button', { class: 'btn sm', type: 'button', onclick: retry }, 'Retry') : null);
}

/**
 * Show a skeleton, fetch, render; failures become an error state with Retry.
 * `quiet` refreshes keep the current content on screen and on failure.
 */
export async function load(box, fetcher, render, { quiet = false } = {}) {
  if (!quiet || !box.childNodes.length) box.replaceChildren(skeleton());
  try {
    const data = await fetcher();
    box.replaceChildren(render(data));
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (quiet && box.childNodes.length && !box.querySelector('.skel')) return;
    box.replaceChildren(errorBox(e, () => load(box, fetcher, render)));
  }
}

export function pageHeader(title, crumb, ...tools) {
  return h('header', { class: 'top' },
    h('div', {}, crumb ? h('div', { class: 'crumb' }, crumb) : null, h('h1', { class: 't', tabindex: '-1' }, title)),
    h('div', { class: 'toolbar' }, tools));
}

export const card = (...kids) => h('section', { class: 'card' }, kids);
export const pill = (text, kind = 'mut') => h('span', { class: 'pill ' + kind }, text);

/** Accessible table: caption, scoped headers, scrollable focusable wrapper. */
export function table({ caption, cols, rows, empty: emptyNode }) {
  if (!rows.length) return emptyNode || empty('Nothing here yet', '');
  const capId = nextId('cap');
  const t = h('table', { 'aria-labelledby': capId },
    h('caption', { id: capId, class: 'sr' }, caption),
    h('thead', {}, h('tr', {}, cols.map((c) => h('th', { scope: 'col', class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.map((r, i) => h('tr', {}, cols.map((c) => {
      const v = c.render ? c.render(r, i) : r[c.key];
      return h('td', { class: (c.num ? 'num ' : '') + (c.cls || '') }, v === null || v === undefined || v === '' ? '-' : v);
    })))));
  return h('div', { class: 'wrap-x', tabindex: '0', role: 'region', 'aria-label': caption }, t);
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied to clipboard', 'ok');
  } catch (e) {
    toast('Copy failed: select the text and copy it manually', 'warn');
  }
}

export function debounce(fn, wait) {
  let t = 0;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), wait); };
}
