// Routes: every route the application serves (from the server's route list,
// when it offers one) and every route seen in the evidence, with how often
// each was hit and refused. Declared templates group concrete paths.

import { esc } from '../svg.js';

export class RoutesView {
  constructor(el, ctx) {
    this.el = el;
    this.ctx = ctx;
    this.known = null; // [{ method, path }] from /v1/routes, once fetched
    this.asked = false;
    this.text = '';
  }

  /** Fetch the server's route list once per connection; absent is fine. */
  async fetchKnown() {
    const src = this.ctx.liveSource?.();
    if (!src || this.asked) return;
    this.asked = true;
    try {
      this.known = await src.get('/v1/routes');
      this.render();
    } catch {
      this.known = null; // a core without a route list: observed routes only
    }
  }

  reset() {
    this.asked = false;
    this.known = null;
  }

  rows() {
    const by = new Map();
    const key = (m, p) => `${m} ${p}`;
    // Registered patterns (/accounts/:id, /accounts/{id}) gather the
    // concrete paths that match them.
    const patterns = (this.known ?? []).map((r) => ({ ...r, re: new RegExp(`^${r.path.replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/:[A-Za-z0-9_]+|\{[^}]+\}/g, '[^/]+')}/?$`) }));
    for (const r of this.ctx.model.rows) {
      const p = r.f.kind === 'event' ? r.f.payload : null;
      const h = p?.http_request;
      if (!h) continue;
      const raw = (h.url_path || '/').split('?')[0];
      const hit = patterns.find((x) => x.method === h.http_method && x.re.test(raw));
      const path = hit?.path ?? (p.ivar?.declared_route || raw);
      const k = key(h.http_method, path);
      const e = by.get(k) ?? { method: h.http_method, path, hits: 0, refused: 0, errors: 0, last: undefined, registered: false };
      e.hits++;
      const code = p.http_response?.code ?? 0;
      if (code === 401 || code === 403 || code === 429) e.refused++;
      if (code >= 500) e.errors++;
      e.last = r.f.time;
      by.set(k, e);
    }
    for (const r of this.known ?? []) {
      const k = key(r.method, r.path);
      const e = by.get(k) ?? { method: r.method, path: r.path, hits: 0, refused: 0, errors: 0, last: undefined };
      e.registered = true;
      by.set(k, e);
    }
    return [...by.values()].sort((a, b) => b.hits - a.hits || a.path.localeCompare(b.path));
  }

  render() {
    void this.fetchKnown();
    const t = this.text.toLowerCase();
    const all = this.rows();
    const list = all.filter((r) => !t || `${r.method} ${r.path}`.toLowerCase().includes(t));
    const note = this.known ? `${this.known.length} registered by the application` : 'routes seen in the evidence';
    this.el.innerHTML = `
      <div class="toolbar pane" style="padding:12px 14px">
        <input type="search" id="rt-search" placeholder="Search routes…" value="${esc(this.text)}" aria-label="Search routes">
        <span class="count">${list.length} routes · ${esc(note)}</span>
      </div>
      <section class="pane" aria-label="Routes">
        <table class="table">
          <thead><tr><th>Method</th><th>Route</th><th class="num">Hits</th><th class="num">Refused</th><th class="num">5xx</th><th>Last seen</th><th></th></tr></thead>
          <tbody>${
            list
              .map(
                (r) => `<tr>
                  <td><span class="badge mono">${esc(r.method)}</span></td>
                  <td class="mono">${esc(r.path)}${this.known && !r.registered ? ' <span class="chip warn" title="Seen in evidence, not registered by the application">unregistered</span>' : ''}</td>
                  <td class="num">${r.hits}</td>
                  <td class="num">${r.refused || ''}</td>
                  <td class="num">${r.errors || ''}</td>
                  <td class="mono muted">${r.last ? esc(new Date(r.last).toISOString().slice(11, 19)) : 'never'}</td>
                  <td>${r.hits ? `<a class="btn btn-sm btn-ghost" href="#/events?q=${encodeURIComponent(r.path.replace(/\{[^}]+\}/g, ''))}">Events</a>` : ''}</td>
                </tr>`,
              )
              .join('') || '<tr><td colspan="7" class="empty">No HTTP routes in this evidence yet.</td></tr>'
          }</tbody>
        </table>
      </section>`;
    const input = this.el.querySelector('#rt-search');
    input.addEventListener('input', (e) => {
      this.text = e.target.value;
      const pos = e.target.selectionStart;
      this.render();
      const again = this.el.querySelector('#rt-search');
      again.focus();
      again.setSelectionRange(pos, pos);
    });
  }
}
