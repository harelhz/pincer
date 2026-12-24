'use strict';
// Runs in the head, so that the theme is right on the first paint. The page is
// complete without it; all data stays in the document and is only ever moved,
// hidden or read back as text.
(() => {
  const root = document.documentElement;
  const KEY = 'pincer-theme';
  const read = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const write = v => { try { localStorage.setItem(KEY, v); } catch { /* private window */ } };
  const saved = read();
  if (saved === 'dark' || saved === 'light') root.dataset.theme = saved;
  root.classList.add('js');

  const all = (sel, at = document) => [...at.querySelectorAll(sel)];
  const id = name => document.getElementById(name);
  const num = n => n.toLocaleString('en-US');
  const button = (label, run) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'show';
    b.textContent = label;
    b.addEventListener('click', run);
    return b;
  };
  const cache = new Map();
  const text = e => {
    let t = cache.get(e);
    if (t === undefined) cache.set(e, t = e.textContent.toLowerCase());
    return t;
  };

  // A long list keeps every item in memory and only the first matches in the page.
  class List {
    constructor(box, items, step, what) {
      Object.assign(this, { box, items, step, what, limit: step, hits: null });
      this.note = document.createElement('span');
      this.more = button('', () => { this.limit += step; this.draw(); });
      this.rest = button('', () => { this.limit = Infinity; this.draw(); });
      this.pager = document.createElement('div');
      this.pager.className = 'pager';
      this.pager.append(this.note, this.more, this.rest);
    }
    // Without `keep` everything matches, and nothing is redrawn if that was so before.
    filter(keep) {
      const hits = keep ? this.items.filter(keep) : this.items;
      if (hits !== this.hits) { this.hits = hits; this.draw(); }
      return hits.length;
    }
    draw(limit = this.limit) {
      const part = new DocumentFragment();
      const n = this.hits.length;
      for (const e of this.hits.slice(0, limit)) part.append(e);
      this.box.replaceChildren(part);
      this.box.classList.toggle('all', Math.min(n, limit) > 200);
      this.pager.hidden = n <= limit;
      this.note.textContent = `Showing ${num(Math.min(n, limit))} of ${num(n)} ${this.what}`;
      this.more.textContent = `Show ${num(Math.min(this.step, n - limit))} more`;
      this.rest.textContent = 'Show all';
      this.rest.hidden = n - limit <= this.step;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    // Theme
    const dark = matchMedia('(prefers-color-scheme: dark)');
    const theme = id('theme');
    const isDark = () => root.dataset.theme ? root.dataset.theme === 'dark' : dark.matches;
    const label = () => theme.setAttribute('aria-label', `Switch to ${isDark() ? 'light' : 'dark'} theme`);
    theme.addEventListener('click', () => { write(root.dataset.theme = isDark() ? 'light' : 'dark'); label(); });
    dark.addEventListener('change', label);
    label();

    // Copy buttons
    const say = id('status');
    for (const pre of all('.steps pre')) {
      const code = pre.querySelector('code');
      text(pre.closest('[data-key]')); // remember it without the button
      const b = button('Copy', async () => {
        let ok = true;
        try { await navigator.clipboard.writeText(code.textContent); } catch {
          getSelection().selectAllChildren(code);
          ok = document.execCommand('copy');
        }
        b.textContent = ok ? 'Copied' : 'Press Ctrl+C';
        if (say && ok) say.textContent = 'Command copied';
        setTimeout(() => { b.textContent = 'Copy'; }, 1600);
      });
      b.className = '';
      pre.append(b);
    }

    const q = id('q');
    if (!q) return;
    const cat = id('cat'), clear = id('clear'), chips = all('.chip'), box = document.querySelector('.cards');
    const off = new Set();
    const folds = all('main details');

    // Findings: one card per issue, with every place it was found.
    const cards = all('.f').map(e => {
      const at = all('[data-at]', e);
      e.classList.remove('late');
      let list = null;
      if (at.length > 6) {
        for (const a of at) a.classList.remove('late');
        list = new List(e.querySelector('.at'), at, 6, 'places');
        list.box.after(list.pager);
      }
      const head = [...e.querySelectorAll('h3, .cat, .fix, .body > .detail')].map(x => x.textContent.toLowerCase()).join('\n');
      return { e, at, list, head, sev: e.dataset.sev, cat: e.dataset.cat };
    });
    const board = box && new List(box, cards.map(c => c.e), 60, 'issues');
    if (board) box.after(board.pager);

    // Hosts, audits and steps: a heading and the parts below it.
    const groups = all('[data-group]').map(e => ({ e, parts: all('[data-part]', e), head: e.querySelector('[data-key]'), section: e.closest('section') }));

    // Tables
    const order = new Intl.Collator('en', { numeric: true, sensitivity: 'base' });
    const tables = all('[data-list]').map(t => {
      const rows = all('tbody tr', t);
      all('tbody.late', t).forEach(b => b.remove());
      const list = new List(t.tBodies[0], rows, 100, 'rows');
      const wrap = t.parentElement;
      wrap.after(list.pager);
      const heads = all('thead th', t);
      heads.forEach((th, col) => {
        const numeric = th.classList.contains('num');
        const key = numeric ? r => Number(r.cells[col].textContent.replaceAll(',', '')) : r => r.cells[col].textContent;
        const b = button(th.textContent, () => {
          const dir = th.getAttribute('aria-sort');
          // Numbers are most interesting from the top; a third click restores the original order.
          const [first, second] = numeric ? ['descending', 'ascending'] : ['ascending', 'descending'];
          const to = !dir ? first : dir === first ? second : '';
          for (const o of heads) o.removeAttribute('aria-sort');
          if (to) {
            th.setAttribute('aria-sort', to);
            const sign = to === 'ascending' ? 1 : -1;
            const keys = new Map(rows.map(r => [r, key(r)]));
            const by = numeric ? (a, b) => a - b : order.compare;
            list.items = rows.toSorted((x, y) => sign * by(keys.get(x), keys.get(y)));
          } else list.items = rows;
          const shown = new Set(list.hits);
          list.filter(shown.size < rows.length ? r => shown.has(r) : null);
        });
        b.className = '';
        th.replaceChildren(b);
      });
      return { list, section: t.closest('section'), badge: t.closest('.kind')?.querySelector('[data-kind]') };
    });

    const badges = all('[data-n]').map(e => ({ e, of: e.dataset.n, total: e.textContent }));
    const total = num(cards.reduce((n, c) => n + c.at.length, 0));
    const empty = new Map(all('main > section').filter(s => s.id !== 'summary').map(s => {
      const p = document.createElement('p');
      p.className = 'none';
      p.textContent = 'Nothing here matches.';
      p.hidden = true;
      s.append(p);
      return [s.id, p];
    }));

    // Mark the matches without touching the document.
    const mark = terms => {
      if (!window.Highlight || !CSS.highlights) return;
      CSS.highlights.delete('found');
      if (!terms.length) return;
      const ranges = [];
      const walk = document.createTreeWalker(id('main'), NodeFilter.SHOW_TEXT);
      while (walk.nextNode() && ranges.length < 3000) {
        const n = walk.currentNode, t = n.data.toLowerCase();
        if (t.length !== n.data.length || n.parentElement.closest('[hidden], button, #summary')) continue;
        for (const w of terms) {
          for (let i = t.indexOf(w); i >= 0; i = t.indexOf(w, i + w.length)) {
            const r = new Range();
            r.setStart(n, i);
            r.setEnd(n, i + w.length);
            ranges.push(r);
          }
        }
      }
      CSS.highlights.set('found', new Highlight(...ranges));
    };

    let last = '';
    const update = () => {
      const terms = q.value.toLowerCase().split(/\s+/).filter(Boolean);
      const wanted = cat ? cat.value : '';
      const found = {};
      const add = (k, n) => { found[k] = (found[k] || 0) + n; };
      const bySev = {};
      for (const c of cards) {
        const open = terms.filter(t => !c.head.includes(t));
        const inCat = !wanted || c.cat === wanted;
        const keep = open.length ? a => open.every(t => text(a).includes(t)) : null;
        c.n = 0;
        if (inCat && c.list) c.n = c.list.filter(keep);
        else if (inCat) for (const a of c.at) { a.hidden = Boolean(keep) && !keep(a); if (!a.hidden) c.n++; }
        bySev[c.sev] = (bySev[c.sev] || 0) + c.n;
        c.ok = c.n > 0 && !off.has(c.sev);
        if (c.ok) add('findings', c.n);
      }
      if (board) {
        const ok = new Set(cards.filter(c => c.ok).map(c => c.e));
        board.filter(ok.size < cards.length ? e => ok.has(e) : null);
      }
      for (const c of chips) c.querySelector('.n').textContent = num(bySev[c.dataset.sev] || 0);
      for (const g of groups) {
        const open = terms.filter(t => !text(g.head).includes(t));
        let n = 0;
        for (const p of g.parts) {
          p.hidden = !open.every(t => text(p).includes(t));
          if (!p.hidden) n++;
        }
        g.e.hidden = !n && open.length > 0;
        if (!g.e.hidden) add(g.section.id, 'each' in g.e.dataset ? n : 1);
      }
      for (const t of tables) {
        const n = t.list.filter(terms.length ? r => terms.every(w => text(r).includes(w)) : null);
        if (t.badge) t.badge.textContent = num(n);
        add(t.section.id, n);
        t.list.box.closest('.kind, .scroll').hidden = !n;
      }
      const narrowed = terms.length > 0 || wanted !== '' || off.size > 0;
      let sum = 0;
      for (const b of badges) {
        const n = num(found[b.of] || 0);
        b.e.textContent = n === b.total || b.e.closest('.rail') ? n : `${n} of ${b.total}`;
      }
      for (const [k, p] of empty) { p.hidden = Boolean(found[k]); sum += found[k] || 0; }
      if (terms.join() !== last) {
        last = terms.join();
        for (const d of folds) d.open = terms.some(t => text(d).includes(t));
      }
      clear.hidden = !narrowed;
      const seen = num(found.findings || 0);
      say.textContent = !narrowed ? '' : !terms.length ? `${seen} of ${total} findings` : sum === 1 ? '1 match' : `${num(sum)} matches`;
      mark(terms);
    };

    const reset = () => {
      q.value = '';
      if (cat) cat.value = '';
      off.clear();
      for (const c of chips) c.setAttribute('aria-pressed', 'true');
      update();
    };
    let wait = 0;
    q.addEventListener('input', () => { clearTimeout(wait); wait = setTimeout(update, 90); });
    q.form.addEventListener('submit', e => { e.preventDefault(); clearTimeout(wait); update(); });
    clear.addEventListener('click', () => { reset(); q.focus(); });
    if (cat) cat.addEventListener('change', update);
    for (const c of chips) {
      c.addEventListener('click', () => {
        const s = c.dataset.sev;
        if (!off.delete(s)) off.add(s);
        c.setAttribute('aria-pressed', String(!off.has(s)));
        update();
      });
    }
    const more = id('more-filters'), panel = id('filters');
    if (more) more.addEventListener('click', () => more.setAttribute('aria-expanded', String(panel.classList.toggle('open'))));
    document.addEventListener('keydown', e => {
      if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !e.target.closest('input, select, textarea')) {
        e.preventDefault();
        q.focus();
        q.select();
      } else if (e.key === 'Escape' && e.target === q) {
        if (q.value) { q.value = ''; update(); } else q.blur();
      }
    });

    // A link may point to a card that is filtered out or not in the page yet.
    const reveal = hash => {
      const c = cards.find(c => '#' + c.e.id === hash);
      if (!c) return;
      if (!c.ok) reset();
      const i = board.hits.indexOf(c.e);
      if (i >= board.limit) { board.limit = i + 1; board.draw(); }
    };
    document.addEventListener('click', e => {
      const a = e.target.closest('a[href^="#f"]');
      if (a) reveal(a.getAttribute('href'));
    });

    // Paper has no buttons: print everything that matches the filters.
    const lists = [board, ...cards.map(c => c.list), ...tables.map(t => t.list)];
    let opened = [];
    addEventListener('beforeprint', () => {
      for (const l of lists) l?.draw(Infinity);
      opened = all('details:not([open])');
      for (const d of opened) d.open = true;
    });
    addEventListener('afterprint', () => {
      for (const l of lists) l?.draw();
      for (const d of opened) d.open = false;
    });

    // Section navigation
    const links = all('.rail a').map(a => ({ a, s: document.querySelector(a.getAttribute('href')) }));
    const rail = document.querySelector('.rail');
    let current = null, queued = false;
    const follow = () => {
      queued = false;
      const end = innerHeight + scrollY >= root.scrollHeight - 4 && scrollY > 0;
      const now = end ? links.at(-1) : links.findLast(l => l.s.getBoundingClientRect().top < innerHeight * .35) || links[0];
      if (now === current) return;
      current?.a.removeAttribute('aria-current');
      current = now;
      now.a.setAttribute('aria-current', 'true');
      if (rail.scrollWidth > rail.clientWidth) rail.scrollTo({ left: now.a.offsetLeft - 60 });
    };
    addEventListener('scroll', () => { if (!queued) { queued = true; requestAnimationFrame(follow); } }, { passive: true });
    update(); // first, because `follow` measures the page and it should be short by then
    follow();
    const go = () => {
      reveal(location.hash);
      if (location.hash) id(location.hash.slice(1))?.scrollIntoView();
    };
    addEventListener('hashchange', go);
    go();
  });
})();
