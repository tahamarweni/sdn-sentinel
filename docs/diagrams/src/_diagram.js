// Draws orthogonal connectors between absolutely positioned boxes of #d.
// Arrow spec: {f, t: element ids; fs, ts: side 'l'|'r'|'t'|'b'; fo, to: position along the side (0..1);
//              k: kind (colour/dash); label: text ('\n' = new line); lp: label position along the path (0..1);
//              straight: direct (diagonal) line; via: x (horizontal links) or y (vertical links) of the middle segment; y / x: force a straight
//              horizontal / vertical link at that coordinate; both: arrowheads at both ends; w: stroke width}
const KINDS = {
  web: { c: '#2563eb' }, ctl: { c: '#334155' }, mirror: { c: '#059669', d: '7 5' }, auth: { c: '#7c3aed' },
  mgmt: { c: '#64748b', d: '3 4' }, resp: { c: '#d97706' }, deny: { c: '#dc2626', d: '6 4' }, data: { c: '#0891b2' },
  ml: { c: '#4f46e5' }, net: { c: '#2563eb' }, sec: { c: '#059669' }, soft: { c: '#94a3b8', d: '5 4' },
};
const NS = 'http://www.w3.org/2000/svg';
function el(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}
function anchor(id, side, f, root) {
  const n = document.getElementById(id);
  if (!n) throw new Error('missing element ' + id);
  const r = n.getBoundingClientRect(), o = root.getBoundingClientRect();
  const x = r.left - o.left, y = r.top - o.top;
  f = f ?? 0.5;
  return { l: [x, y + r.height * f], r: [x + r.width, y + r.height * f], t: [x + r.width * f, y], b: [x + r.width * f, y + r.height] }[side];
}
function route(a, b, fs, ts, via) {
  const h = s => s === 'l' || s === 'r';
  if (h(fs) && h(ts)) {
    if (Math.abs(a[1] - b[1]) < 0.5) return [a, b];
    const mx = via ?? (a[0] + b[0]) / 2; return [a, [mx, a[1]], [mx, b[1]], b];
  }
  if (!h(fs) && !h(ts)) {
    if (Math.abs(a[0] - b[0]) < 0.5) return [a, b];
    const my = via ?? (a[1] + b[1]) / 2; return [a, [a[0], my], [b[0], my], b];
  }
  return h(fs) ? [a, [b[0], a[1]], b] : [a, [a[0], b[1]], b];
}
function pathD(pts, r = 9) {
  let d = `M${pts[0][0]},${pts[0][1]}`;
  for (let i = 1; i < pts.length - 1; i++) {
    const [px, py] = pts[i - 1], [cx, cy] = pts[i], [nx, ny] = pts[i + 1];
    const l1 = Math.hypot(cx - px, cy - py), l2 = Math.hypot(nx - cx, ny - cy), rr = Math.min(r, l1 / 2, l2 / 2);
    const ax = cx - (cx - px) / l1 * rr, ay = cy - (cy - py) / l1 * rr, bx = cx + (nx - cx) / l2 * rr, by = cy + (ny - cy) / l2 * rr;
    d += ` L${ax},${ay} Q${cx},${cy} ${bx},${by}`;
  }
  const z = pts[pts.length - 1];
  return d + ` L${z[0]},${z[1]}`;
}
function along(pts, f) {
  const segs = []; let tot = 0;
  for (let i = 1; i < pts.length; i++) { const L = Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]); segs.push(L); tot += L; }
  let want = tot * f;
  for (let i = 0; i < segs.length; i++) {
    if (want <= segs[i] || i === segs.length - 1) {
      const t = segs[i] ? want / segs[i] : 0;
      return [pts[i][0] + (pts[i + 1][0] - pts[i][0]) * t, pts[i][1] + (pts[i + 1][1] - pts[i][1]) * t];
    }
    want -= segs[i];
  }
}
function marker(defs, id, color) {
  const m = el('marker', { id, viewBox: '0 0 10 10', refX: 8.5, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse', markerUnits: 'userSpaceOnUse' }, defs);
  m.setAttribute('markerWidth', 11); m.setAttribute('markerHeight', 11);
  el('path', { d: 'M0,0 L10,5 L0,10 z', fill: color }, m);
}
function draw(arrows) {
  const root = document.getElementById('d');
  const svg = el('svg', { class: 'wires', width: root.offsetWidth, height: root.offsetHeight });
  root.appendChild(svg);
  const defs = el('defs', {}, svg);
  for (const [k, v] of Object.entries(KINDS)) marker(defs, 'm-' + k, v.c);
  const labels = el('g', {}, svg);
  for (const s of arrows) {
    const K = KINDS[s.k || 'ctl'];
    let a = anchor(s.f, s.fs || 'r', s.fo, root), b = anchor(s.t, s.ts || 'l', s.to, root);
    if (s.y != null) { a = [a[0], s.y]; b = [b[0], s.y]; }
    if (s.x != null) { a = [s.x, a[1]]; b = [s.x, b[1]]; }
    const pts = s.straight ? [a, b] : route(a, b, s.fs || 'r', s.ts || 'l', s.via);
    const p = el('path', { d: pathD(pts), fill: 'none', stroke: K.c, 'stroke-width': s.w || 1.9, 'stroke-linejoin': 'round', 'stroke-linecap': 'round', 'marker-end': `url(#m-${s.k || 'ctl'})` }, svg);
    if (s.plain) p.removeAttribute('marker-end');
    if (K.d) p.setAttribute('stroke-dasharray', K.d);
    if (s.both) p.setAttribute('marker-start', `url(#m-${s.k || 'ctl'})`);
    if (s.label) {
      const [lx, ly] = along(pts, s.lp ?? 0.5);
      const g = el('g', {}, labels);
      const lines = s.label.split('\n');
      const t = el('text', { x: lx, y: ly - (lines.length - 1) * 7.5 + 4, 'text-anchor': s.la || 'middle', 'font-size': 11.8, 'font-weight': 600, fill: K.c,
        'font-family': 'Inter, "Segoe UI", Arial, "Liberation Sans", sans-serif' }, g);
      lines.forEach((ln, i) => { const ts = el('tspan', { x: lx, dy: i ? 15 : 0 }, t); ts.textContent = ln; });
      const bb = t.getBBox();
      const bg = el('rect', { x: bb.x - 6, y: bb.y - 3, width: bb.width + 12, height: bb.height + 6, rx: 6, fill: '#fff', stroke: K.c, 'stroke-opacity': 0.25 }, null);
      g.insertBefore(bg, t);
    }
  }
  svg.appendChild(labels);  // keep labels above every wire
}
function legendLine(kind, text) {
  const K = KINDS[kind];
  return `<span class="k"><svg width="34" height="10"><line x1="0" y1="5" x2="27" y2="5" stroke="${K.c}" stroke-width="2.2" ${K.d ? `stroke-dasharray="${K.d}"` : ''}/><path d="M25,0 L34,5 L25,10 z" fill="${K.c}"/></svg>${text}</span>`;
}
function render(arrows) {
  document.querySelectorAll('[data-legend]').forEach(n => {
    n.innerHTML = n.dataset.legend.split(';').map(p => { const [k, t] = p.split('='); return legendLine(k.trim(), t.trim()); }).join('') + (n.dataset.note ? `<span class="note">${n.dataset.note}</span>` : '');
  });
  document.fonts.ready.then(() => { draw(arrows); window.__ready = true; });
}
