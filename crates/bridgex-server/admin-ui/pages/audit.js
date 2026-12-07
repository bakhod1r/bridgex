// Audit log: paged table and chain verification.
import { h, pageHeader, card, load, table, toast, errText, announce, pill } from '../ui.js';
import { get, qs } from '../api.js';
import { dateTime, num } from '../format.js';

export async function mount(main, ctx) {
  const box = h('div');
  const pager = h('div', { class: 'pager' });
  const result = h('span', { role: 'status', 'aria-live': 'polite' });
  const verify = h('button', { class: 'btn sm', type: 'button' }, 'Verify chain');
  main.replaceChildren(pageHeader('Audit log', 'Manage', result, verify), card(box, pager));
  let rows = [];
  let cursor = null;

  const detailText = (d) => { const s = typeof d === 'string' ? d : JSON.stringify(d); return s === '{}' ? '' : s.slice(0, 200); };
  const draw = () => table({
    caption: 'Audit log, newest first', rows,
    empty: h('div', { class: 'empty' }, h('b', {}, 'No audit entries'), 'Administrative actions are recorded here.'),
    cols: [{ label: 'Time', render: (r) => dateTime(r.ts) }, { label: 'Actor', render: (r) => r.actor },
      { label: 'Action', render: (r) => h('span', { class: 'mono' }, r.action) }, { label: 'Target', render: (r) => r.target },
      { label: 'Details', cls: 'wrapc', render: (r) => detailText(r.details) }, { label: 'IP', render: (r) => r.ip }],
  });
  const drawPager = () => pager.replaceChildren(h('span', {}, `${rows.length} loaded`),
    cursor ? h('button', { class: 'btn sm', type: 'button', onclick: more }, 'Load more') : h('span', {}, rows.length ? 'End of log' : ''));

  async function first() {
    await load(box, async () => { const d = await get('/audit?limit=50', { signal: ctx.signal }); rows = d.items; cursor = d.next_cursor; return null; }, draw);
    drawPager();
  }
  async function more() {
    try { const d = await get('/audit' + qs({ limit: 50, cursor }), { signal: ctx.signal }); rows = rows.concat(d.items); cursor = d.next_cursor; box.replaceChildren(draw()); drawPager(); } catch (e) { toast(errText(e), 'bad'); }
  }
  verify.addEventListener('click', async () => {
    verify.disabled = true;
    result.replaceChildren('Verifying...');
    try {
      const r = await get('/audit/verify', { signal: ctx.signal });
      result.replaceChildren(r.ok ? pill(`Chain intact (${num(r.rows)} rows)`, 'ok') : pill(`Chain broken at row ${r.first_bad}`, 'bad'));
      announce(r.ok ? 'Audit chain verified' : 'Audit chain verification failed');
    } catch (e) { result.replaceChildren(pill(errText(e), 'bad')); } finally { verify.disabled = false; }
  });
  first();
}
