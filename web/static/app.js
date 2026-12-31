(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  $$('[data-toggle]').forEach(b => b.onclick = () => document.getElementById(b.dataset.toggle).classList.toggle('open'));
  $$('[data-submit]').forEach(s => s.onchange = () => s.form.submit());
  $$('[data-print]').forEach(b => b.onclick = () => print());
  const sent = new WeakMap();
  document.addEventListener('submit', e => {
    const b = e.submitter, f = e.target; if (b && b.dataset.confirm && !confirm(b.dataset.confirm)) return e.preventDefault();
    if (e.defaultPrevented || f.getAttribute('method') !== 'post') return;
    const what = [b?.getAttribute('formaction') || f.getAttribute('action'), ...[...new FormData(f)].map(([k, v]) => k + '=' + (v.name ?? v)), b?.name, b?.value].join('\n');
    if (sent.get(f) === what) return e.preventDefault(); // a double click sends the same form only once
    setTimeout(() => { if (!e.defaultPrevented) { sent.set(f, what); setTimeout(() => sent.delete(f), 10000); } });
  });
  const links = $$('aside nav a').filter(a => location.pathname === a.pathname || (!['/app', '/admin'].includes(a.pathname) && location.pathname.startsWith(a.pathname + '/')));
  if (links.length) links.at(-1).classList.add('on');
  if (document.body.classList.contains('app')) {
    const es = new EventSource('/app/live'); window.live = es;
    addEventListener('pagehide', () => es.close()); addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
    es.addEventListener('notification', e => {
      const d = JSON.parse(e.data), u = $('#unread'); u.hidden = false; u.textContent = +(u.textContent || 0) + 1;
      const t = document.createElement('a'); t.className = 'toast'; t.textContent = d.title; t.href = d.href || '/app/notifications'; document.body.append(t); setTimeout(() => t.remove(), 6000);
    });
    // Pages with news reload themselves, unless somebody is typing.
    if ($('[data-live]')) {
      let news, typed = false, wait;
      document.addEventListener('input', () => { typed = true; });
      const fresh = () => {
        if (!typed && !$('details[open]')) return location.reload();
        if ($('#news')) return;
        const t = document.createElement('a'); t.id = 'news'; t.className = 'toast'; t.textContent = 'There is news. Show it'; t.href = location.href; t.onclick = e => { e.preventDefault(); location.reload(); }; document.body.append(t);
      };
      const listen = () => {
        if (document.hidden) { if (news) news.close(); news = null; return; }
        if (news) return;
        news = new EventSource('/app/live/mail');
        news.addEventListener('mail', () => { clearTimeout(wait); wait = setTimeout(fresh, 900); });
      };
      listen(); document.addEventListener('visibilitychange', listen); addEventListener('pagehide', () => news && news.close());
    }
    $$('[data-ask]').forEach(a => a.addEventListener('click', e => { if (!confirm(a.dataset.ask)) e.preventDefault(); }));
  }
})();
