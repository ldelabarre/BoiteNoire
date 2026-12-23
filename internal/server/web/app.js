'use strict';
// ---- helpers ----
const $ = (s, r = document) => r.querySelector(s);
const SVG = 'http://www.w3.org/2000/svg';
function make(el, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat(3).filter(k => k != null && k !== false));
  return el;
}
// All text goes through text nodes: the command lines displayed here come
// from machines we do not necessarily control.
const h = (t, p, ...k) => make(document.createElement(t), p, k);
const s = (t, p, ...k) => make(document.createElementNS(SVG, t), p, k);

const nf = new Intl.NumberFormat('en-GB');
const num = n => nf.format(n);
function bytes(n) {
  const u = ['B', 'kB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i];
}
function dur(ms) {
  if (ms < 1000) return ms + ' ms';
  const x = ms / 1000;
  if (x < 60) return x.toFixed(x < 10 ? 1 : 0) + ' s';
  if (x < 3600) return Math.floor(x / 60) + ' min ' + Math.floor(x % 60) + ' s';
  if (x < 86400) return Math.floor(x / 3600) + ' h ' + Math.floor(x % 3600 / 60) + ' min';
  return Math.floor(x / 86400) + ' d ' + Math.floor(x % 86400 / 3600) + ' h';
}
const date = (t, o) => new Date(t).toLocaleString('en-GB', o);
const clock = t => date(t, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const stamp = t => date(t, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const when = t => new Date(t).toDateString() === new Date().toDateString() ? clock(t) : stamp(t);
const local = t => new Date(t - new Date(t).getTimezoneOffset() * 60000).toISOString().slice(0, 19);
const plural = (n, w, p) => num(n) + ' ' + (n === 1 ? w : p || w + 's');

async function api(path, params, signal) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v !== '' && v != null) q.set(k, v);
  return answer(await fetch('/api/' + path + '?' + q, { signal }));
}
const send = async (path, body) => answer(await fetch('/api/' + path, { method: 'POST', body: body instanceof FormData ? body : JSON.stringify(body) }));
async function answer(r) {
  const j = await r.json().catch(() => ({ error: 'unreadable response' }));
  if (r.status === 401) { login(); throw new DOMException('', 'AbortError'); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// ---- state: everything lives in the URL, for links and the Back button ----
const RANGES = [['15m', '15 min', 9e5], ['1h', '1 h', 36e5], ['6h', '6 h', 216e5], ['24h', '24 h', 864e5], ['7d', '7 d', 6048e5]];
// Names used before the interface was translated to English: old links still work.
const OLD = { carte: 'map', recherche: 'search', resultats: 'results' };
let st = {}, hosts = [], ai = '', skewNow = 0, timer, ctl, lastView = '';
function read() {
  const [path, q] = location.hash.slice(1).split('?');
  const p = Object.fromEntries(new URLSearchParams(q || ''));
  const [, view, id] = (path || '/map').split('/');
  st = { ...p, view: OLD[view] || view || 'map', id: +id || 0 };
  if (OLD[st.tab]) st.tab = OLD[st.tab];
  if (!(+st.from < +st.to)) { delete st.from; delete st.to; if (!RANGES.some(r => r[0] === st.r)) st.r = '1h'; }
}
function link(c) {
  const n = { ...st, ...c }, { view, id, ...q } = n;
  if (c.from) delete q.r;
  if (c.r) { delete q.from; delete q.to; }
  for (const k in q) if (q[k] === '' || q[k] == null) delete q[k];
  return '#/' + view + (id && view === 'machine' ? '/' + id : '') + '?' + new URLSearchParams(q);
}
const clean = { q: '', kind: '', tab: '', peer: '', peerIP: '', proc: '', ph: '', gen: '', rule: '', level: '', sh: '' };
const go = (c, replace) => { const l = link(c); replace ? location.replace(l) : location.hash = l; };
function win() {
  if (st.from) return [+st.from, +st.to];
  const now = Date.now() + skewNow;
  return [now - RANGES.find(r => r[0] === st.r)[2], now];
}
const hostById = id => hosts.find(x => x.id === id);
const hostName = id => hostById(id)?.label || 'machine ' + id;
const online = x => x.lastSeen > Date.now() + skewNow - 30000;

// ---- page frame ----
function login(msg) {
  clearTimeout(timer);
  lastView = '';
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, 'aria-label': 'Password', placeholder: 'Password' });
  const out = h('div', { class: 'bad', role: 'alert' }, msg || '');
  $('#app').replaceChildren(h('form', {
    class: 'login panel', onsubmit: async e => {
      e.preventDefault();
      const r = await fetch('/api/login', { method: 'POST', body: JSON.stringify({ password: pw.value }) });
      if (r.ok) return render();
      out.textContent = (await r.json()).error;
      pw.select();
    }
  }, h('h1', {}, 'Boîte noire'), pw, h('button', { class: 'primary' }, 'Sign in'), out));
  pw.focus();
}

// The header is rebuilt on every refresh, so its open state lives here.
let authorOpen = false;
function author() {
  const out = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
  return h('details', { class: 'author', open: authorOpen, ontoggle: e => { if (e.target.isConnected) authorOpen = e.target.open; } },
    h('summary', { 'data-keep': 'author' }, 'Author'),
    h('div', {}, h('b', {}, 'Luis Delabarre'),
      h('a', { href: 'mailto:luis.delabarre@gmail.com' }, 'luis.delabarre@gmail.com'),
      out('https://www.linkedin.com/in/luisdelabarre', 'www.linkedin.com/in/luisdelabarre')));
}
function closeAuthor() {
  authorOpen = false;
  $('.author')?.removeAttribute('open');
}
addEventListener('pointerdown', e => { if ($('.author')?.open && !e.target.closest('.author')) closeAuthor(); }, true);

function header(from, to) {
  const shift = d => { const w = to - from; go({ from: Math.round(from + d * w), to: Math.round(to + d * w) }); };
  const a = h('input', { type: 'datetime-local', step: 1, 'aria-label': 'Start', value: local(from) });
  const b = h('input', { type: 'datetime-local', step: 1, 'aria-label': 'End', value: local(to) });
  const apply = () => { const x = +new Date(a.value), y = +new Date(b.value); if (x < y) go({ from: x, to: y }); };
  a.addEventListener('change', apply); b.addEventListener('change', apply);
  return h('header', {},
    h('a', { class: 'brand', href: link({ view: 'map', ...clean }) }, h('img', { src: 'icon.svg', alt: '' }), 'Boîte noire'),
    author(),
    h('nav', {}, h('a', { href: link({ view: 'map', ...clean }), class: st.view === 'map' && 'on' }, 'Map'),
      h('a', { href: link({ view: 'search', ...clean }), class: st.view === 'search' && 'on' }, 'Search'),
      h('a', { href: link({ view: 'sigma', ...clean, sh: st.view === 'machine' ? st.id : '' }), class: st.view === 'sigma' && 'on' }, 'Sigma rules'),
      st.view === 'machine' && h('a', { class: 'on', href: link({}) }, hostName(st.id))),
    h('div', { class: 'time' },
      h('div', { class: 'seg' }, RANGES.map(([k, n]) => h('button', { class: !st.from && st.r === k && 'on', onclick: () => go({ r: k }) }, n))),
      h('button', { title: 'Previous time range', 'aria-label': 'Previous time range', onclick: () => shift(-1) }, '‹'), a, '–', b,
      h('button', { title: 'Next time range', 'aria-label': 'Next time range', onclick: () => shift(1) }, '›'),
      h('button', { onclick: async () => { await fetch('/api/logout', { method: 'POST' }); login(); } }, 'Sign out')));
}

// Version of the server that delivered this page, known from the first response.
let version;
async function render(auto) {
  clearTimeout(timer);
  ctl?.abort();
  const { signal } = ctl = new AbortController();
  read();
  tip();
  soon = false;
  try {
    const x = await api('hosts', {}, signal);
    // The server has been upgraded: a tab left open would keep the old interface.
    if ((version ??= x.version) !== x.version) return location.reload();
    hosts = x.hosts; ai = x.ai || ''; skewNow = x.now - Date.now();
    const [from, to] = win();
    const view = { machine: machineView, search: searchView, sigma: sigmaView }[st.view] || mapView;
    // A refresh must not disturb what the user is typing.
    const main = await view(from, to, signal);
    if (signal.aborted) return;
    const f = document.activeElement, keep = f?.dataset?.keep, pos = f?.selectionStart, y = scrollY;
    if (!(auto && f?.type === 'datetime-local')) {
      // The right-hand panel stays in place: the user may be reading or typing in it.
      const top = header(from, to), body = h('main', {}, main);
      if ($('#app > main')) { $('#app > header').replaceWith(top); $('#app > main').replaceWith(body); } else $('#app').replaceChildren(top, body);
      if (keep) { const n = $(`[data-keep="${keep}"]`); n?.focus(); n?.setSelectionRange?.(pos, pos); }
      const key = st.view + st.id;
      scrollTo(0, key === lastView ? y : 0);
      lastView = key;
      main.after?.();
    }
    await drawer(signal);
  } catch (e) {
    if (e.name === 'AbortError') return;
    $('#app').querySelector('.err')?.remove();
    const box = h('div', { class: 'err', role: 'alert' }, 'Unable to load data: ' + e.message);
    $('main') ? $('main').prepend(box) : $('#app').replaceChildren(box);
  }
  // The rules page shows nothing live: redrawing it would only get in the way.
  if ((!st.from || soon) && !signal.aborted && st.view !== 'sigma') timer = setTimeout(() => dragging ? render.later = true : render(true), soon ? 2000 : 10000);
}
let dragging = false, soon = false; // soon: something is about to change

function tip(e, ...kids) {
  const t = $('#tip');
  if (!e) { t.hidden = true; return; }
  t.replaceChildren(...kids.flat().filter(Boolean));
  t.hidden = false;
  const r = t.getBoundingClientRect();
  t.style.left = Math.min(e.clientX + 14, innerWidth - r.width - 8) + 'px';
  t.style.top = (e.clientY + 14 + r.height > innerHeight ? e.clientY - r.height - 10 : e.clientY + 14) + 'px';
}

// ---- DNS names ----
// The name is chosen by the owner of the address: always show the address next to it.
// The end of a name says more than its beginning, so that is the part we keep.
const UNSURE = 'Unconfirmed name: published by the owner of the address, but it does not resolve back to it.';
const short = (n, max) => n.length > max ? '…' + n.slice(1 - max) : n;
const dnsName = (d, max = 48) => h('span', { title: d.name + (d.sure ? '' : '\n' + UNSURE) }, short(d.name, max), !d.sure && h('span', { class: 'muted' }, ' (unconfirmed)'));

// ---- map ----
const SERVICES = { 22: 'ssh', 25: 'smtp', 53: 'dns', 80: 'http', 123: 'ntp', 389: 'ldap', 443: 'https', 445: 'smb', 514: 'syslog', 636: 'ldaps', 873: 'rsync', 2049: 'nfs', 3306: 'mysql', 5432: 'postgresql', 5672: 'amqp', 6379: 'redis', 6443: 'kubernetes', 8080: 'http', 8443: 'https', 9092: 'kafka', 9200: 'elasticsearch', 11211: 'memcached', 27017: 'mongodb' };
const portName = p => p.port + '/' + p.proto + (SERVICES[p.port] ? ' ' + SERVICES[p.port] : '');
const EXT_MAX = 12;
let pos = {}, viewBox = null, sel = null;
try { pos = JSON.parse(localStorage.bnPos || '{}'); } catch { }

function buildGraph(edges) {
  const nodes = new Map(), out = new Map(), weight = new Map();
  for (const x of hosts) nodes.set('h' + x.id, { id: 'h' + x.id, host: x, name: x.label });
  for (const e of edges) for (const ip of [e.srcIP, e.dstIP]) if (ip) weight.set(ip, (weight.get(ip) || 0) + e.out + e.back + e.conns);
  const top = new Set([...weight].sort((a, b) => b[1] - a[1]).slice(0, weight.size > EXT_MAX + 1 ? EXT_MAX : EXT_MAX + 1).map(x => x[0]));
  const end = (id, ip, dns) => {
    if (id) return 'h' + id;
    if (st.ext === '0') return null;
    const k = top.has(ip) ? 'x' + ip : 'others';
    if (!nodes.has(k)) nodes.set(k, { id: k, ip: k === 'others' ? null : ip, dns: k === 'others' ? null : dns, name: k === 'others' ? (weight.size - top.size) + ' other addresses' : dns?.name || ip });
    return k;
  };
  for (const e of edges) {
    const a = end(e.src, e.srcIP, e.srcName), b = end(e.dst, e.dstIP, e.dstName);
    if (!a || !b || !nodes.has(a) || !nodes.has(b)) continue;
    const k = a + '>' + b, o = out.get(k);
    if (!o) out.set(k, { ...e, id: k, a, b, ports: [...e.ports] });
    else { for (const f of ['conns', 'fails', 'out', 'back']) o[f] += e[f]; mergePorts(o.ports, e.ports); }
  }
  return { nodes: [...nodes.values()], edges: [...out.values()] };
}
function mergePorts(into, more) {
  for (const p of more) {
    const o = into.find(x => x.port === p.port && x.proto === p.proto);
    if (o) { o.conns += p.conns; o.fails += p.fails; o.bytes += p.bytes; } else into.push({ ...p });
  }
  into.sort((a, b) => b.bytes - a.bytes || b.conns - a.conns);
}

// Force-directed layout, computed in one go. Known positions do not move:
// the map stays recognisable from one refresh to the next.
function layout(g) {
  const fresh = g.nodes.filter(n => !pos[n.id]);
  g.nodes.forEach((n, i) => {
    const r = n.host ? 170 : 330, t = i / g.nodes.length * 2 * Math.PI;
    n.x = pos[n.id]?.[0] ?? r * Math.cos(t); n.y = pos[n.id]?.[1] ?? r * Math.sin(t);
    n.free = !pos[n.id];
  });
  if (fresh.length) {
    const by = Object.fromEntries(g.nodes.map(n => [n.id, n]));
    for (let k = 0, heat = 40; k < 400; k++, heat *= .988) {
      for (const n of g.nodes) n.fx = -n.x * .012, n.fy = -n.y * .02;
      for (let i = 0; i < g.nodes.length; i++) for (let j = 0; j < i; j++) {
        const a = g.nodes[i], b = g.nodes[j];
        let dx = a.x - b.x || .1 * (i - j), dy = (a.y - b.y || .1) * 1.6;
        const f = 26000 / Math.max(dx * dx + dy * dy, 100) / Math.sqrt(dx * dx + dy * dy);
        a.fx += dx * f; a.fy += dy * f; b.fx -= dx * f; b.fy -= dy * f;
      }
      for (const e of g.edges) {
        const a = by[e.a], b = by[e.b], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, f = (d - 210) * .04 / d;
        a.fx += dx * f; a.fy += dy * f; b.fx -= dx * f; b.fy -= dy * f;
      }
      for (const n of g.nodes) if (n.free) {
        const m = Math.hypot(n.fx, n.fy) || 1, c = Math.min(m, heat) / m;
        n.x += n.fx * c; n.y += n.fy * c;
      }
    }
    savePos(g);
  }
}
function savePos(g) {
  for (const n of g.nodes) pos[n.id] = [Math.round(n.x), Math.round(n.y)];
  try { localStorage.bnPos = JSON.stringify(pos); } catch { }
}
const halfW = n => n.host ? Math.max(38, n.name.length * 4.2 + 14) : 7;

async function mapView(from, to, signal) {
  const g = buildGraph(await api('graph', { from, to }, signal));
  layout(g);
  const by = Object.fromEntries(g.nodes.map(n => [n.id, n]));
  if (sel && !by[sel] && !g.edges.some(e => e.id === sel)) sel = null;
  const svg = s('svg', { role: 'img', 'aria-label': 'Map of traffic between machines' }), side = h('aside', { class: 'side' });
  const pairs = new Set(g.edges.map(e => e.id));

  function geom(e) {
    const a = by[e.a], b = by[e.b], bend = pairs.has(e.b + '>' + e.a) ? 26 : 0;
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
    const cx = (a.x + b.x) / 2 - dy / d * bend * 2, cy = (a.y + b.y) / 2 + dx / d * bend * 2;
    const edgeAt = (n, tx, ty, gap) => { // edge of the node, towards the control point
      const ux = tx - n.x, uy = ty - n.y, w = halfW(n) + gap, hh = (n.host ? 17 : 7) + gap;
      const k = n.host ? Math.min(w / Math.abs(ux || 1e-6), hh / Math.abs(uy || 1e-6)) : hh / (Math.hypot(ux, uy) || 1);
      return [n.x + ux * k, n.y + uy * k];
    };
    const [x1, y1] = edgeAt(a, cx, cy, 1), [x2, y2] = edgeAt(b, cx, cy, 9), t = Math.atan2(y2 - cy, x2 - cx);
    const tipX = x2 + 8 * Math.cos(t), tipY = y2 + 8 * Math.sin(t), p = (o, r) => (x2 + r * Math.cos(t + o)) + ',' + (y2 + r * Math.sin(t + o));
    return [`M${x1},${y1}Q${cx},${cy} ${x2},${y2}`, `${tipX},${tipY} ${p(Math.PI / 2, 5)} ${p(-Math.PI / 2, 5)}`];
  }
  function draw() {
    const near = new Set([sel]);
    for (const e of g.edges) if (e.a === sel || e.b === sel || e.id === sel) near.add(e.id).add(e.a).add(e.b);
    const cls = (id, on) => (on ? ' on' : '') + (sel && !near.has(id) ? ' dim' : '');
    svg.replaceChildren(...g.edges.flatMap(e => {
      const [d, arrow] = geom(e), allFail = e.fails && e.fails >= e.conns;
      const c = cls(e.id, near.has(e.id) && sel) + (allFail ? ' fail' : '');
      return [s('path', { d, class: 'edge' + c, 'stroke-width': Math.min(1 + Math.log10(1 + (e.out + e.back) / 1000), 7).toFixed(1) }), s('polygon', { points: arrow, class: 'arrow' + c }),
        s('path', { d, class: 'hit', 'data-id': e.id, onclick: () => pick(e.id), onpointermove: ev => tip(ev, edgeTip(e, by)), onpointerleave: () => tip() })];
    }), ...g.nodes.map(n => {
      const w = halfW(n), el = s('g', { class: 'node' + (n.host ? online(n.host) ? '' : ' off' : ' ext') + cls(n.id, n.id === sel), transform: `translate(${n.x},${n.y})`, tabindex: 0, role: 'button', 'aria-label': label(n),
        onkeydown: ev => { if (ev.key === 'Enter') pick(n.id); }, ondblclick: () => n.host && go({ view: 'machine', id: n.host.id }) },
        n.host ? s('rect', { x: -w, y: -17, width: 2 * w, height: 34, rx: 7 }) : s('circle', { r: 7 }),
        s('text', { y: n.host ? 4.5 : 21 }, n.dns ? short(n.name, 32) + (n.dns.sure ? '' : ' (unconfirmed)') : n.name), n.dns && s('text', { y: 34 }, n.ip));
      el.addEventListener('pointerdown', ev => dragNode(ev, n, el));
      return el;
    }));
  }
  function frame() {
    if (!viewBox) {
      const xs = g.nodes.map(n => n.x), ys = g.nodes.map(n => n.y), r = svg.getBoundingClientRect(), pad = 90;
      let w = Math.max(...xs) - Math.min(...xs) + 2 * pad, hh = Math.max(...ys) - Math.min(...ys) + 2 * pad;
      const k = Math.max(w / (r.width || 1), hh / (r.height || 1), .8), cx = (Math.max(...xs) + Math.min(...xs)) / 2, cy = (Math.max(...ys) + Math.min(...ys)) / 2;
      w = r.width * k; hh = r.height * k;
      viewBox = [cx - w / 2, cy - hh / 2, w, hh];
    }
    svg.setAttribute('viewBox', viewBox.join(' '));
  }
  const pick = id => { sel = sel === id ? null : id; draw(); panel(); };
  const scale = () => viewBox[2] / svg.getBoundingClientRect().width;
  function track(ev, move, done) {
    ev.preventDefault(); ev.stopPropagation();
    dragging = true;
    const x0 = ev.clientX, y0 = ev.clientY;
    let moved = false;
    const m = e => { if (moved || Math.hypot(e.clientX - x0, e.clientY - y0) > 4) { moved = true; tip(); move((e.clientX - x0) * scale(), (e.clientY - y0) * scale()); } };
    const u = () => { removeEventListener('pointermove', m); removeEventListener('pointerup', u); removeEventListener('pointercancel', u); dragging = false; done(moved); if (render.later) { render.later = false; render(true); } };
    addEventListener('pointermove', m); addEventListener('pointerup', u); addEventListener('pointercancel', u);
  }
  let lastClick = 0;
  function dragNode(ev, n) {
    const x = n.x, y = n.y;
    track(ev, (dx, dy) => { n.x = x + dx; n.y = y + dy; draw(); }, moved => {
      if (moved) return savePos(g);
      const t = Date.now();
      if (n.host && t - lastClick < 350) return go({ view: 'machine', id: n.host.id });
      lastClick = t;
      if (sel !== n.id) pick(n.id);
    });
  }
  svg.addEventListener('pointerdown', ev => {
    if (ev.target !== svg) return;
    const [x, y] = viewBox;
    track(ev, (dx, dy) => { viewBox[0] = x - dx; viewBox[1] = y - dy; frame(); }, moved => { if (!moved && sel) pick(sel); });
  });
  svg.addEventListener('wheel', ev => {
    ev.preventDefault();
    const r = svg.getBoundingClientRect(), k = Math.exp(Math.sign(ev.deltaY) * .12), px = viewBox[0] + (ev.clientX - r.left) * scale(), py = viewBox[1] + (ev.clientY - r.top) * scale();
    if (viewBox[2] * k < 150 || viewBox[2] * k > 20000) return;
    viewBox = [px - (px - viewBox[0]) * k, py - (py - viewBox[1]) * k, viewBox[2] * k, viewBox[3] * k];
    frame();
  }, { passive: false });

  function edgeRow(e, me) {
    const o = by[e.a === me ? e.b : e.a];
    return h('button', { class: 'row', onclick: () => pick(e.id) }, h('span', { class: 'grow' }, o.dns ? [dnsName(o.dns), h('div', { class: 'muted' }, o.ip)] : o.name, h('div', { class: 'muted' }, e.ports.slice(0, 3).map(portName).join(', '))),
      e.fails > 0 && h('span', { class: 'bad' }, num(e.fails) + ' failed'), h('span', { class: 'num' }, bytes(e.out + e.back)));
  }
  const show = (...k) => side.replaceChildren(...k.flat().filter(Boolean));
  function panel() {
    const n = by[sel], e = g.edges.find(x => x.id === sel);
    if (n) {
      const out = g.edges.filter(x => x.a === n.id), inn = g.edges.filter(x => x.b === n.id);
      show(h('h2', {}, n.name), dnsLine(n),
        n.host && h('div', { class: 'muted' }, hostLine(n.host)),
        h('div', { class: 'act' }, n.host ? h('button', { class: 'primary', onclick: () => go({ view: 'machine', id: n.host.id }) }, 'Explore this machine')
          : n.ip && h('button', { onclick: () => go({ view: 'search', ...clean, tab: 'conns', peerIP: n.ip }) }, 'Show its connections')),
        out.length > 0 && h('h3', {}, 'Connects to'), ...out.map(x => edgeRow(x, n.id)),
        inn.length > 0 && h('h3', {}, 'Receives connections from'), ...inn.map(x => edgeRow(x, n.id)),
        !out.length && !inn.length && h('p', { class: 'muted' }, 'No traffic with any other machine in this time range.'));
    } else if (e) {
      const a = by[e.a], b = by[e.b], from = a.host || b.host;
      show(h('h2', {}, a.name + ' → ' + b.name), dnsLine(a), dnsLine(b),
        h('dl', {}, h('dt', {}, 'Connections'), h('dd', {}, num(e.conns), e.fails > 0 && h('span', { class: 'bad' }, ', ' + num(e.fails) + ' failed')),
          h('dt', {}, 'To ' + (b.ip || b.name)), h('dd', {}, bytes(e.out)), h('dt', {}, 'To ' + (a.ip || a.name)), h('dd', {}, bytes(e.back))),
        (a.host && b.host || (a.host ? b : a).ip) && h('div', { class: 'act' }, h('button', { class: 'primary', onclick: () => go({ view: 'machine', id: from.id, ...clean, tab: 'conns', kind: a.host ? 'out' : 'in', ...(a.host && b.host ? { peer: b.host.id } : { peerIP: (a.host ? b : a).ip }) }) }, 'Show these connections')),
        h('h3', {}, 'Services'),
        h('table', {}, h('tr', {}, h('th', {}, 'Port'), h('th', {}, 'Program'), h('th', { class: 'num' }, 'Connections'), h('th', { class: 'num' }, 'Volume')),
          e.ports.map(p => h('tr', {}, h('td', {}, portName(p)), h('td', {}, p.comm), h('td', { class: 'num' + (p.fails && p.fails >= p.conns ? ' bad' : '') }, num(p.conns)), h('td', { class: 'num' }, bytes(p.bytes))))));
    } else {
      show(h('h2', {}, plural(hosts.length, 'machine')),
        h('p', { class: 'muted' }, 'Click a machine or a link for details, double-click a machine to explore it.'),
        ...hosts.map(x => h('button', { class: 'row', onclick: () => pick('h' + x.id) }, h('span', { class: 'dot' + (online(x) ? '' : ' off') }), h('span', { class: 'grow' }, x.label, h('div', { class: 'muted' }, x.lastSeen ? x.os : 'never connected')),
          !online(x) && x.lastSeen > 0 && h('span', { class: 'muted' }, 'silent for ' + dur(Date.now() + skewNow - x.lastSeen)))),
        !hosts.length && h('p', {}, 'Register a first machine on the server: ', h('span', { class: 'mono' }, 'bn-server agent add NAME')));
    }
  }
  const main = h('div', { class: 'map' }, h('div', { class: 'stage' },
    h('div', { class: 'tools' }, h('button', { class: st.ext !== '0' && 'on', 'aria-pressed': String(st.ext !== '0'), onclick: () => { viewBox = null; go({ ext: st.ext === '0' ? '' : '0' }); } }, 'External addresses'),
      h('button', { onclick: () => { pos = {}; viewBox = null; render(); } }, 'Rearrange')), svg,
    h('div', { class: 'key' }, 'Arrows point from client to server; thickness reflects traffic volume. Dashed red line: every connection failed.')), side);
  main.after = () => { frame(); draw(); panel(); };
  return main;
}
const label = n => n.dns ? n.name + ' (' + n.ip + (n.dns.sure ? '' : ', unconfirmed name') + ')' : n.name;
const dnsLine = n => n.dns && h('div', { class: 'muted' }, n.ip, !n.dns.sure && h('div', {}, UNSURE));
const edgeTip = (e, by) => [h('div', {}, label(by[e.a]) + ' → ' + label(by[e.b])), h('div', {}, 'Connections', h('b', {}, num(e.conns))), e.fails > 0 && h('div', { class: 'bad' }, 'Failures', h('b', {}, num(e.fails))),
  h('div', {}, 'Volume', h('b', {}, bytes(e.out + e.back))), h('div', { class: 'muted' }, e.ports.slice(0, 4).map(portName).join(', '))];
const hostLine = x => [x.os, 'Linux ' + x.kernel, x.cpus + ' CPU', bytes(x.memKB * 1024) + ' RAM', (x.addrs || []).slice(0, 4).join(', ')].filter(Boolean).join(' · ');

// ---- machine ----
async function machineView(from, to, signal) {
  const x = hostById(st.id);
  if (!x) return h('div', { class: 'empty' }, 'This machine does not exist.');
  if (!x.lastSeen) return h('div', { class: 'empty' }, 'This machine is registered, but its agent has never connected.');
  const tab = st.tab || 'procs';
  const [tl, body] = await Promise.all([api('timeline', { host: x.id, from, to, n: 120 }, signal), tabBody(tab, x.id, from, to, signal)]);
  const TABS = [['procs', 'Processes and commands'], ['conns', 'Connections'], ['files', 'Files'], ['listen', 'Listening ports'], ['protect', 'Protections']];
  return h('div', { class: 'page' },
    h('div', { class: 'head' }, h('h1', {}, x.label), x.name && x.name !== x.label && h('span', {}, x.name), h('span', { class: 'muted' }, hostLine(x))),
    (!online(x) || x.lost > 0 || x.missing || Math.abs(x.skew) > 5000) && h('div', { class: 'warn' },
      !online(x) && h('div', {}, 'Silent for ' + dur(Date.now() + skewNow - x.lastSeen) + ' (last data: ' + stamp(x.lastSeen) + ').'),
      x.missing && h('div', {}, 'Its kernel does not support collecting: ' + x.missing.join(', ') + '.'),
      x.lost > 0 && h('div', {}, plural(x.lost, 'event lost', 'events lost') + ' since registration: the machine was producing them too fast.'),
      Math.abs(x.skew) > 5000 && h('div', {}, 'Its clock is ' + dur(Math.abs(x.skew)) + (x.skew > 0 ? ' ahead of' : ' behind') + ' the server: its timeline is shifted accordingly.')),
    h('section', { class: 'panel charts' }, h('div', { class: 'bar' }, h('span', { class: 'muted' }, 'Drag across a chart to zoom in on a time range.'),
      h('button', { onclick: () => go({ from: Math.round(from - (to - from) / 2), to: Math.round(Math.min(to + (to - from) / 2, Math.max(to, Date.now() + skewNow))) }) }, 'Zoom out')),
      chart(tl, from, to, 'Load', [['cpu', 'CPU', 'blue'], ['mem', 'Memory', 'orange']], 'line'),
      chart(tl, from, to, 'Programs launched', [['execs', 'Programs', 'blue']], 'bar'),
      chart(tl, from, to, 'Connections opened', [['in', 'Inbound', 'blue'], ['out', 'Outbound', 'aqua'], ['fails', 'Failed', 'crit']], 'bar', !x.files || x.files === 'off'),
      x.files && x.files !== 'off' && chart(tl, from, to, 'Files', [['mods', 'Modified', 'blue'], ['reads', x.files === 'all' ? 'Read' : 'Sensitive reads', 'orange']], 'bar', true)),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, TABS.map(([k, n]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ ...clean, tab: k }) }, n))), body));
}

function nice(m) { const p = 10 ** Math.floor(Math.log10(m || 1)); return Math.max(1, [1, 2, 5, 10].find(k => k * p >= m) * p); }
function ticks(from, to) {
  const steps = [1e3, 5e3, 1e4, 3e4, 6e4, 3e5, 6e5, 18e5, 36e5, 108e5, 216e5, 432e5, 864e5, 1728e5, 6048e5], st = steps.find(x => (to - from) / x <= 8) || 6048e5;
  const off = new Date(from).getTimezoneOffset() * 60000, out = [];
  for (let t = Math.ceil((from - off) / st) * st + off; t <= to; t += st) out.push([t, st >= 864e5 ? date(t, { day: '2-digit', month: 'short' }) : date(t, { hour: '2-digit', minute: '2-digit', ...(st < 6e4 && { second: '2-digit' }) })]);
  return out;
}
function chart(tl, from, to, title, series, kind, axis) {
  const W = 1000, L = 44, H = kind === 'line' ? 90 : 70, B = tl.buckets, hh = H + (axis ? 20 : 4);
  const max = kind === 'line' ? 100 : nice(Math.max(...B.map(b => series.reduce((a, [k]) => a + b[k], 0))));
  const svg = s('svg', { viewBox: `0 0 ${W} ${hh}`, height: hh, role: 'img', 'aria-label': title });
  // The actual width is only known once displayed: draw at that point.
  const paint = w => {
    if (!w) return;
    const X = t => L + (t - from) / (to - from) * (w - L - 4), Y = v => H - v / max * (H - 8);
    svg.setAttribute('viewBox', `0 0 ${w} ${hh}`);
    const kids = [0, max / 2, max].map(v => (v === max / 2 && v % 1) ? null : [s('line', { class: 'g', x1: L, x2: w - 4, y1: Y(v), y2: Y(v) }), s('text', { x: L - 6, y: Y(v) + 4, 'text-anchor': 'end' }, num(v) + (kind === 'line' ? '%' : ''))]);
    if (axis) for (const [t, n] of ticks(from, to)) kids.push(s('text', { x: X(t), y: H + 16, 'text-anchor': X(t) > w - 30 ? 'end' : 'middle' }, n));
    if (kind === 'line') for (const [k, , c] of series) {
      let d = '', last = -Infinity;
      B.forEach((b, i) => { if (b[k] == null) return; d += (i - last <= Math.max(1, Math.ceil(25000 / tl.step)) ? 'L' : 'M') + X(b.t + tl.step / 2).toFixed(1) + ',' + Y(b[k]).toFixed(1); last = i; });
      kids.push(s('path', { d, class: 's-' + c, 'stroke-linecap': 'round' }));
    } else for (const b of B) {
      let v = 0;
      const x = X(b.t), bw = Math.max(X(b.t + tl.step) - x - 2, 1);
      for (const [k, , c] of series) if (b[k]) { kids.push(s('rect', { class: 'f-' + c, x, width: bw, y: Y(v + b[k]), height: Math.max(Y(v) - Y(v + b[k]) - (v ? 1 : 0), 1), rx: Math.min(2, bw / 3) })); v += b[k]; }
    }
    const cross = s('line', { class: 'x', y1: 0, y2: H, visibility: 'hidden' }), brush = s('rect', { class: 'brush', y: 0, height: H, visibility: 'hidden' });
    svg.replaceChildren(...kids.flat(2).filter(Boolean), cross, brush);
    const at = e => { const r = svg.getBoundingClientRect(); return Math.min(Math.max(from + (e.clientX - r.left - L) / (w - L - 4) * (to - from), from), to); };
    svg.onpointermove = e => {
      const b = B[Math.min(Math.floor((at(e) - from) / tl.step), B.length - 1)];
      if (!b) return;
      const x = X(b.t + tl.step / 2);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x); cross.setAttribute('visibility', 'visible');
      tip(e, h('div', { class: 'muted' }, when(b.t) + ' – ' + clock(b.t + tl.step)), series.map(([k, n, c]) => h('div', {}, h('i', { class: 'dot c-' + c }), n, h('b', {}, b[k] == null ? 'no data' : kind === 'line' ? Math.round(b[k]) + '%' : num(b[k])))));
    };
    svg.onpointerleave = () => { cross.setAttribute('visibility', 'hidden'); tip(); };
    svg.onpointerdown = e => {
      if (e.button) return;
      const t0 = at(e);
      dragging = true;
      svg.setPointerCapture(e.pointerId);
      const m = ev => { const a = X(Math.min(t0, at(ev))), z = X(Math.max(t0, at(ev))); brush.setAttribute('x', a); brush.setAttribute('width', z - a); brush.setAttribute('visibility', 'visible'); };
      const u = ev => {
        svg.removeEventListener('pointermove', m); dragging = false;
        const a = Math.round(Math.min(t0, at(ev))), z = Math.round(Math.max(t0, at(ev)));
        brush.setAttribute('visibility', 'hidden');
        if (X(z) - X(a) > 6 && ev.type === 'pointerup') go({ from: a, to: Math.max(z, a + 1000) });
        else if (render.later) { render.later = false; render(true); }
      };
      svg.addEventListener('pointermove', m);
      svg.addEventListener('pointerup', u, { once: true });
      svg.addEventListener('pointercancel', u, { once: true });
    };
  };
  new ResizeObserver(r => paint(Math.round(r[0].contentRect.width))).observe(svg);
  return h('div', { class: 'chart' }, h('div', { class: 't' }, h('b', {}, title), series.length > 1 && series.map(([, n, c]) => h('span', { class: 'key-i' }, h('i', { class: 'c-' + c }), n))), svg);
}

// ---- lists ----
let typing;
function filters(kinds, hint, total, max) {
  return h('div', { class: 'filters' },
    h('input', { type: 'search', 'data-keep': 'q', placeholder: hint, 'aria-label': hint, value: st.q || '', oninput: e => { clearTimeout(typing); const v = e.target.value; typing = setTimeout(() => go({ q: v }, true), 300); } }),
    h('select', { 'aria-label': 'Filter', 'data-keep': 'kind', onchange: e => go({ kind: e.target.value }) }, kinds.map(([k, n]) => h('option', { value: k, selected: k === (st.kind || '') }, n))),
    (st.peer || st.peerIP) && h('span', { class: 'chip' }, 'with ' + (st.peer ? hostName(+st.peer) : st.peerIP), h('button', { 'aria-label': 'Remove this filter', onclick: () => go({ peer: '', peerIP: '' }) }, '×')),
    h('span', { class: 'muted' }, total >= max ? 'more than ' + num(max) + ' results' : plural(total, 'result')));
}
async function list(path, params, cols, row, kinds, hint, signal) {
  const page = 200, r = await api(path, { ...params, limit: page }, signal);
  const body = h('tbody', {}, r.rows.map(row));
  let n = r.rows.length;
  const more = h('button', { class: 'more', hidden: n >= r.total, onclick: async () => {
    more.disabled = true;
    clearTimeout(timer); // otherwise the refresh would collapse the list
    try { const x = await api(path, { ...params, limit: page, offset: n }); body.append(...x.rows.map(row)); n += x.rows.length; more.hidden = !x.rows.length || n >= r.total; } finally { more.disabled = false; }
  } }, 'Show more');
  return h('div', {}, filters(kinds, hint, r.total, r.max),
    r.total ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', ''))))), body)) : h('div', { class: 'empty' }, 'Nothing in this time range.'), more);
}
const opener = (host, id) => ({ class: 'click', tabindex: 0, onclick: () => getSelection().isCollapsed && go({ ph: host, proc: id, gen: '' }), onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) go({ ph: host, proc: id, gen: '' }); } });
function result(p) {
  if (p.oom) return h('span', { class: 'bad' }, 'killed, out of memory');
  if (!p.end) return h('span', { class: 'muted' }, 'running');
  if (p.guess) return h('span', { class: 'muted' }, 'end unknown');
  if (p.signal) return h('span', { class: 'bad' }, 'signal ' + p.signal);
  return p.code ? h('span', { class: 'bad' }, 'exit code ' + p.code) : 'ok';
}
function life(x, from, to, bad) {
  const a = Math.max(0, (x.start - from) / (to - from)) * 110, b = Math.min(1, ((x.end || to) - from) / (to - from)) * 110;
  return s('svg', { class: 'life', viewBox: '0 0 110 14' }, s('rect', { y: 5, width: 110, height: 4, rx: 2 }), s('rect', { class: 'v' + (bad ? ' bad' : ''), x: Math.min(a, 107), y: 3, width: Math.max(b - a, 3), height: 8, rx: 1.5 }));
}
const machineCell = (all, id) => all && h('td', { class: 'nw' }, hostName(id));
function procsList(host, from, to, signal) {
  const all = !host;
  return list('procs', { host, from, to, q: st.q, kind: st.kind ?? '' }, [all && 'Machine', 'Start', 'Timeline', '#Duration', '#PID', 'User', 'Command', 'Result'], p =>
    h('tr', opener(p.host, p.id), machineCell(all, p.host), h('td', { class: 'nw' }, when(p.start)), h('td', {}, life(p, from, to, p.code || p.signal || p.oom)), h('td', { class: 'num' }, p.end ? dur(p.end - p.start) : ''), h('td', { class: 'num' }, p.pid),
      h('td', { class: 'nw' }, p.user, p.login && p.login !== p.user && h('span', { class: 'muted' }, ' (' + p.login + ')')), h('td', { class: 'cmd mono' }, h('span', { title: p.cmd }, p.cmd || '[' + p.comm + ']')), h('td', { class: 'nw' }, result(p))),
    [['', 'All processes'], ['exec', 'Programs launched'], ['failed', 'Failed']], 'Command, user, service, PID', signal);
}
const ap = (a, p) => (a.includes(':') ? '[' + a + ']' : a) + ':' + p;
function connRow(all, from, to) {
  return c => h('tr', c.proc ? opener(c.host, c.proc) : {}, machineCell(all, c.host), h('td', { class: 'nw' }, c.existing ? 'before ' : '', when(c.start)), from && h('td', {}, life(c, from, to, c.failed)), h('td', { class: 'num' }, c.end ? dur(c.end - c.start) : ''),
    h('td', { class: 'nw' }, c.in ? '← inbound' : '→ outbound'), h('td', { class: 'nw' }, c.peer || c.name ? [c.peer ? hostName(c.peer) : dnsName(c.name), h('span', { class: 'muted' }, ' ' + c.raddr)] : c.raddr), h('td', { class: 'nw' }, portName({ port: c.in ? c.lport : c.rport, proto: c.proto })),
    h('td', { class: 'nw' }, c.comm, c.pid > 0 && h('span', { class: 'muted' }, ' ' + c.pid)), h('td', { class: 'num' }, bytes(c.tx)), h('td', { class: 'num' }, bytes(c.rx)),
    h('td', { class: 'nw' }, c.failed ? h('span', { class: 'bad' }, c.err) : !c.end ? h('span', { class: 'muted' }, 'open') : c.guess ? h('span', { class: 'muted' }, 'end unknown') : 'closed'));
}
const connCols = (all, wide) => [all && 'Machine', 'Start', wide && 'Timeline', '#Duration', 'Direction', 'Remote', 'Service', 'Program', '#Sent', '#Received', 'State'];
function connsList(host, from, to, signal) {
  return list('conns', { host, from, to, q: st.q, kind: st.kind, peer: st.peer, peerIP: st.peerIP }, connCols(!host, true), connRow(!host, from, to),
    [['', 'All connections'], ['out', 'Outbound'], ['in', 'Inbound'], ['failed', 'Failed']], 'Address, DNS name, port, program, PID', signal);
}
const OPS = { create: ['Created'], write: ['Written'], rename: ['Renamed'], delete: ['Deleted', 'bad'], read: ['Read', 'muted'] };
const baseName = p => p.slice(p.lastIndexOf('/', p.length - 2) + 1);
// The directory is subdued so that the file name reads first.
function fileCell(f) {
  const group = f.path.endsWith('/'), name = baseName(f.path);
  return h('td', { class: 'path mono' }, h('div', { title: f.path }, h('span', { class: 'dir' }, f.path.slice(0, f.path.length - name.length)), h('span', { class: 'name' }, name)),
    group && h('div', { class: 'muted' }, 'other files in this directory, grouped'),
    f.old && h('div', { class: 'muted' }, (f.op === 'rename' ? 'was: ' : 'link to ') + f.old));
}
const fileCols = (all, who) => [all && 'Machine', 'Time', 'Access', '#Count', 'File', who && 'Program', who && 'User'];
function fileRow(all, who) {
  return f => h('tr', who && f.proc ? opener(f.host, f.proc) : {}, machineCell(all, f.host), h('td', { class: 'nw', title: f.end > f.start ? 'until ' + when(f.end) : null }, when(f.start)),
    h('td', { class: 'nw ' + (OPS[f.op]?.[1] || '') }, OPS[f.op]?.[0] || f.op), h('td', { class: 'num' }, num(f.count)), fileCell(f),
    who && h('td', { class: 'nw' }, f.comm, f.pid > 0 && h('span', { class: 'muted' }, ' ' + f.pid)), who && h('td', { class: 'nw' }, f.user));
}
function filesList(host, from, to, signal) {
  const x = hostById(host);
  if (x && !x.files) return h('div', { class: 'empty' }, 'The agent on this machine does not collect file accesses yet: upgrade it.');
  const off = x?.files === 'off' && h('p', { class: 'muted' }, 'File collection is disabled on this machine (BN_FILES=0 in its agent.conf).');
  const l = list('files', { host, from, to, q: st.q, kind: st.kind }, fileCols(!host, true), fileRow(!host, true),
    [['', 'All accesses'], ['mods', 'Modifications'], ['create', 'Creations'], ['write', 'Writes'], ['rename', 'Renames'], ['delete', 'Deletions'], ['read', 'Reads']], 'Path, program, user, PID', signal);
  return off ? l.then(b => h('div', {}, off, b)) : l;
}
async function tabBody(tab, host, from, to, signal) {
  if (tab === 'conns') return connsList(host, from, to, signal);
  if (tab === 'files') return filesList(host, from, to, signal);
  if (tab === 'protect') return protectionsList(host, signal);
  if (tab !== 'listen') return procsList(host, from, to, signal);
  const l = await api('listeners', { host, from, to }, signal);
  if (!l.length) return h('div', { class: 'empty' }, 'No listening port recorded in this time range.');
  return h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, ['Service', 'Address', 'Program', 'First seen', 'Last seen'].map(x => h('th', {}, x))),
    l.map(p => h('tr', p.proc ? opener(host, p.proc) : {}, h('td', {}, portName(p)), h('td', { class: 'mono' }, ['0.0.0.0', '::'].includes(p.addr) ? 'all' : p.addr), h('td', {}, p.comm || h('span', { class: 'muted' }, 'unknown'), p.pid > 0 && h('span', { class: 'muted' }, ' ' + p.pid)), h('td', { class: 'nw' }, when(p.first)), h('td', { class: 'nw' }, when(p.last))))));
}

// ---- search across all machines ----
async function searchView(from, to, signal) {
  const tab = st.tab || '';
  return h('div', { class: 'page' }, h('div', { class: 'head' }, h('h1', {}, 'Search'), h('span', { class: 'muted' }, 'across all machines')),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, [['', 'Processes and commands'], ['conns', 'Connections'], ['files', 'Files']].map(([k, n]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ kind: '', peer: '', peerIP: '', tab: k }) }, n))),
      await ({ conns: connsList, files: filesList }[tab] || procsList)(0, from, to, signal)));
}

// ---- process details ----
async function drawer(signal) {
  if (st.rule && !st.proc) return ruleDrawer(signal);
  if (!st.proc) { $('.drawer')?.remove(); return; }
  if (st.gen) return draftDrawer();
  const host = +st.ph, close = () => go({ proc: '', ph: '' });
  let body;
  try {
    const d = await api('proc', { host, id: st.proc }, signal), p = d.proc;
    const one = q => h('button', { class: 'row', onclick: () => go({ proc: q.id }) }, h('span', { class: 'muted num' }, q.pid), h('span', { class: 'grow mono' }, q.cmd || '[' + q.comm + ']'), h('span', { class: 'muted num' }, when(q.start)));
    body = [h('h2', {}, p.comm + ' '), h('div', { class: 'muted' }, hostName(host) + ' · PID ' + p.pid), h('pre', { class: 'mono' }, p.cmd || '[' + p.comm + ']'),
      h('dl', {}, [['Executable', p.exe], ['User', p.user + (p.login && p.login !== p.user ? ', session opened by ' + p.login : '')], ['Service', p.unit], ['Start', stamp(p.start)], ['End', p.end ? stamp(p.end) : '—'], ['Duration', p.end ? dur(p.end - p.start) : dur(Math.max(0, Date.now() + skewNow - p.start))], ['Result', result(p)], !p.exec && ['Origin', 'copy (fork) of its parent, with no program of its own']]
        .filter(x => x && x[1]).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'act' }, h('button', { onclick: () => go({ view: 'machine', id: host, ...clean, from: p.start - 60000, to: Math.max(p.start + 60000, Math.min(p.end || p.start + 6e5, p.start + 36e5) + 60000) }) }, 'Show the machine at that time'),
        ai && p.exec && [' ', h('button', { onclick: () => newDraft({ host, proc: p.id, conn: 0 }, [p.cmd || p.comm]) }, 'Generate a Sigma rule'),
          ' ', h('button', { onclick: () => newDraft({ host, proc: p.id, conn: 0 }, [p.cmd || p.comm], 'protect') }, 'Generate an eBPF protection')]),
      d.ancestors.length > 0 && [h('h3', {}, 'Launched by'), d.ancestors.map(one)],
      d.children.length > 0 && [h('h3', {}, 'Launched' + (d.children.length === 200 ? ' (latest 200)' : '')), d.children.map(one)],
      d.conns.length > 0 && [h('h3', {}, 'Connections' + (d.conns.length === 200 ? ' (latest 200)' : '')), h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, [ai && 'Sigma rule', ai && 'Protection', ...connCols(false)].filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), d.conns.map(c => {
        const tr = connRow(false)({ ...c, proc: 0 });
        const origin = { host, proc: p.id, conn: c.id }, lines = [(c.in ? 'Inbound connection from ' : 'Outbound connection to ') + ap(c.raddr, c.rport) + (c.in ? ' on port ' + c.lport : '') + ' (' + c.proto + '), by ' + (c.comm || 'an unknown program'), p.cmd || p.comm];
        if (ai) tr.prepend(h('td', {}, h('button', { 'aria-label': 'Generate a Sigma rule for this connection', onclick: () => newDraft(origin, lines) }, 'Generate')),
          h('td', {}, (!c.in || c.proto === 'tcp') && h('button', { 'aria-label': 'Generate an eBPF protection against this connection', onclick: () => newDraft(origin, lines, 'protect') }, 'Block')));
        return tr;
      })))],
      d.files.length > 0 && [h('h3', {}, 'Files' + (d.files.length === 200 ? ' (latest 200 accesses)' : '')), h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, [ai && 'Protection', ...fileCols()].filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), d.files.map(f => {
        const tr = fileRow()(f);
        if (ai) tr.prepend(h('td', {}, ['read', 'write', 'create'].includes(f.op) && f.path[0] === '/' && h('button', { 'aria-label': 'Generate an eBPF protection against this access', onclick: () => newDraft({ host, proc: p.id, conn: 0, file: f.id }, [OPS[f.op][0] + ' ' + f.path, p.cmd || p.comm], 'protect') }, 'Block')));
        return tr;
      })))]];
  } catch (e) {
    if (e.name === 'AbortError') return;
    body = [h('p', { class: 'muted' }, 'This process is not in the data: ' + e.message)];
  }
  showDrawer(st.proc, 'Process details', close, body);
}
function showDrawer(id, label, close, body) {
  const old = $('.drawer'), top = old?.dataset.id === id ? old.scrollTop : 0;
  const el = h('aside', { class: 'drawer', 'data-id': id, 'aria-label': label }, h('button', { class: 'close', onclick: close }, 'Close'), body);
  old ? old.replaceWith(el) : $('#app').append(el);
  el.scrollTop = top;
}

// ---- AI drafting: Sigma rules and eBPF protections ----
// The draft lives here, not in the URL: closing the panel does not lose it.
let dr = null;
const KINDS = { sigma: ['New Sigma rule', 'rule', 'Rule'], protect: ['New eBPF protection', 'protection', 'eBPF program'] };
const draftKey = (o, kind) => kind === 'protect' ? 'x' + (o.conn ? 'c' + o.conn : o.file ? 'f' + o.file : 'p') : String(o.conn || 'p');
const draftId = (o, kind) => o.host + '/' + o.proc + '/' + draftKey(o, kind);
async function newDraft(origin, lines, kind = 'sigma') {
  const same = dr && draftId(dr.origin, dr.kind) === draftId(origin, kind);
  if (!same) {
    if (dr?.state === 'ready' && dr.edited && !confirm('Discard the current draft, “' + draftTitle(dr.text) + '”?')) return;
    dr = { origin, lines, kind, state: 'idle', minutes: 60 };
  }
  go({ gen: draftKey(origin, kind) });
  if (dr.state === 'idle' || dr.state === 'error') startDraft(dr);
}
const draftTitle = t => /^\/\/ *(.+)/.exec(t)?.[1] || (/^title: *(.*)$/m.exec(t)?.[1] || 'untitled').replace(/^(['"])(.*)\1$/, '$2');
async function startDraft(d) {
  Object.assign(d, { state: 'running', since: Date.now(), error: '', check: null, edited: false, id: '' });
  paintDraft();
  try {
    const { id } = await send(d.kind + '/draft', d.origin);
    if (d !== dr || d.state !== 'running') return send('sigma/draft/cancel', { id });
    d.id = id;
    for (let missed = 0; d === dr && d.state === 'running' && d.id === id;) {
      await new Promise(ok => setTimeout(ok, 1000));
      let x;
      // A brief network outage does not stop the drafting.
      try { x = await api('sigma/draft', { id }); missed = 0; } catch (e) { if (e.name === 'AbortError' || ++missed > 10) throw e; continue; }
      if (d.state !== 'running' || d.id !== id || !x.done) continue;
      if (x.error) throw new Error(x.error);
      d.state = 'ready'; d.text = x.source;
      paintDraft();
      checkDraft(d);
    }
  } catch (e) {
    d.state = 'error'; d.error = e.name === 'AbortError' ? 'Session expired.' : e.message;
    paintDraft();
  }
}
function stopDraft(d) {
  if (d.id) send('sigma/draft/cancel', { id: d.id }).catch(() => { });
  d.state = 'idle';
  go({ gen: '' });
}
// check validates d.text; paint displays d.check, first empty, then filled in.
async function check(d, origin, paint) {
  d.ctl?.abort();
  const { signal } = d.ctl = new AbortController(), [from, to] = win().map(Math.round);
  d.check = null;
  paint();
  try {
    const c = await answer(await fetch('/api/' + (d.kind || 'sigma') + '/check', { method: 'POST', signal, body: JSON.stringify({ ...origin, source: d.text, from, to }) }));
    if (signal.aborted) return;
    d.check = { ...c, from, to };
  } catch (e) { if (e.name === 'AbortError') return; d.check = { failed: e.message }; }
  paint();
}
const checkDraft = d => check(d, d.origin, paintCheck);
const editor = (d, paint, recheck) => {
  const area = h('textarea', { class: 'mono', spellcheck: 'false', 'aria-label': d.kind === 'protect' ? 'Program, in C' : 'Rule, in YAML format', rows: Math.min(Math.max(d.text.split('\n').length + 1, 14), 34), value: d.text, oninput: () => {
    d.text = area.value; d.edited = true; d.check = null; d.ctl?.abort(); d.saveError = '';
    paint();
    clearTimeout(d.typing); d.typing = setTimeout(recheck, 700);
  } });
  return area;
};
async function saveDraft(d) {
  d.saving = true; d.saveError = '';
  paintCheck();
  try {
    const { id } = await send('sigma/save', { source: d.text });
    if (d === dr) dr = null;
    go({ view: 'sigma', ...clean, sh: d.origin.host, rule: id });
  } catch (e) { d.saving = false; if (e.name !== 'AbortError') d.saveError = e.message; paintCheck(); }
}
function download(name, text, ext = '.yml') {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: ext === '.yml' ? 'application/yaml' : 'text/plain' })), download: (name.normalize('NFD').replace(/[^\w]+/g, '_').replace(/^_+|_+$/g, '').toLowerCase().slice(0, 80) || 'rule') + ext });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
function draftDrawer() {
  const id = 'gen' + st.ph + '/' + st.proc + '/' + st.gen;
  if ($('.drawer')?.dataset.id !== id) { showDrawer(id, KINDS[st.gen[0] === 'x' ? 'protect' : 'sigma'][0], () => go({ gen: '' }), h('div', { id: 'draft', class: 'edit' })); paintDraft(); }
}
const draftShown = () => dr && $('#draft') && +st.ph === dr.origin.host && +st.proc === dr.origin.proc && st.gen === draftKey(dr.origin, dr.kind);
function paintDraft() {
  const box = $('#draft'), d = dr;
  if (!box) return;
  const [name, what, heading] = KINDS[st.gen?.[0] === 'x' ? 'protect' : 'sigma'], title = h('h2', {}, name);
  // URL reopened after a reload: nothing is sent without a click.
  if (!draftShown() || d.state === 'idle') return box.replaceChildren(title, h('p', { class: 'muted' }, 'No draft in progress for this entry.'), h('button', { onclick: () => go({ gen: '' }) }, 'Back to details'));
  const from = [h('h3', {}, 'Source event, on ' + hostName(d.origin.host)), h('pre', { class: 'mono' }, d.lines.join('\n'))];
  if (d.state === 'running') {
    const age = h('span', { class: 'muted' }), tick = () => { age.textContent = dur(Math.floor((Date.now() - d.since) / 1000) * 1000 || 0).replace(/^0 ms$/, '0 s').replace(/\.\d/, ''); if (age.isConnected && d.state === 'running') setTimeout(tick, 1000); };
    box.replaceChildren(title, ...from, h('p', { role: 'status' }, ai + ' is drafting the ' + what + '… ', age), h('p', { class: 'muted' }, 'This can take several minutes without a GPU. You can close this panel and come back with the same button.'),
      h('button', { onclick: () => stopDraft(d) }, 'Cancel'));
    return tick();
  }
  if (d.state === 'error') return box.replaceChildren(title, ...from, h('div', { class: 'warn', role: 'alert' }, 'The ' + what + ' could not be drafted: ' + d.error + (/[.!?]$/.test(d.error) ? '' : '.')), h('button', { class: 'primary', onclick: () => startDraft(d) }, 'Retry'));
  const area = editor(d, paintCheck, () => d === dr && checkDraft(d));
  box.replaceChildren(title, h('p', { class: 'muted' }, 'Draft written by ' + ai + ', to be reviewed and corrected. Nothing has been ' + (d.kind === 'protect' ? 'sent to the machine' : 'saved') + ' yet.'), ...from, h('h3', {}, heading), area, h('div', { id: 'check', role: 'status' }));
  paintCheck();
}
const warn = t => h('div', { class: 'warn' }, t);
// The server's verdict on a rule; line: it was drafted from an event, which it must match.
function checkResult(c, host, line) {
  if (!c) return { out: [h('p', { class: 'muted' }, 'Checking…')] };
  if (c.failed) return { out: [warn('The check failed: ' + c.failed)] };
  if (c.error) return { out: [warn('Invalid rule: ' + c.error)] };
  if (c.support === 'none') return { valid: true, out: [warn('Valid rule, but not applicable here: ' + c.reason + '.')] };
  const l = c.procs || c.conns || c.files || [], conn = !!c.conns, period = 'on ' + hostName(host) + ', from ' + stamp(c.from) + ' to ' + stamp(c.to);
  const found = c.others < 0 ? 'Too much data to count its ' + (line ? 'other ' : '') + 'matches: choose a shorter time range.'
    : c.others ? ['It ' + (line ? 'also ' : '') + 'matches ', h('b', {}, line ? plural(c.others, 'other event') : plural(c.others, 'event')), ' ' + period + (c.others > l.length ? ', including:' : ':')]
      : 'No ' + (line ? 'other ' : '') + 'event matched ' + period + '.';
  return { valid: true, out: [!line ? h('p', {}, '✓ Valid rule.') : c.match ? h('p', {}, '✓ Valid rule that matches the source event.') : warn('Valid rule, but it does not match the source event.'),
    c.missing?.length > 0 && warn('Fields not collected: ' + c.missing.join(', ') + '. The rule may miss some cases.'),
    host > 0 && h('p', {}, found),
    l.length > 0 && h('ul', { class: 'mono' }, l.map(x => h('li', {}, c.files ? OPS[x.op][0].toLowerCase() + ' ' + x.path + ' ' + x.comm : conn ? (x.in ? '← ' : '→ ') + ap(x.raddr, x.rport) + ' ' + x.comm : cutText(x.cmd || x.comm, 200))))].filter(Boolean) };
}
function paintCheck() {
  const box = $('#check'), d = dr;
  if (!box || !draftShown() || d.state !== 'ready') return;
  if (d.kind === 'protect') return paintProtect(box, d);
  const c = d.check, { out, valid } = checkResult(c, d.origin.host, true), sure = valid && c.match && c.support !== 'none';
  box.replaceChildren(...out, ...(d.saveError ? [warn('Not saved: ' + d.saveError)] : []),
    h('div', { class: 'act' }, h('button', { class: sure && 'primary', disabled: !valid || d.saving, onclick: () => saveDraft(d) }, valid && !sure ? 'Save anyway' : 'Save rule'), ' ',
      h('button', { onclick: () => download(draftTitle(d.text), d.text) }, 'Download (.yml)'), ' ',
      h('button', { disabled: d.saving, onclick: () => (!d.edited || confirm('Replace the draft and your corrections?')) && startDraft(d) }, 'Generate again')));
}
// ---- eBPF protections ----
const LIVES = [[60, '1 hour'], [1440, '24 hours'], [10080, '7 days'], [0, 'Permanent']];
// Why a machine would not apply a protection; empty: it would.
const noProtect = x => !x?.protect ? 'The agent on this machine cannot apply protections yet: upgrade it.'
  : x.protect === 'none' ? 'The kernel of this machine cannot apply protections: the BPF LSM is not enabled.'
    : x.protect === 'off' ? 'This machine does not accept protections: set BN_PROTECT=1 in its /etc/boitenoire/agent.conf, then restart bn-agent.' : '';
function paintProtect(box, d) {
  const c = d.check, x = hostById(d.origin.host), name = hostName(d.origin.host), why = noProtect(x), valid = c && !c.failed && !c.error, out = [];
  if (!c) out.push(h('p', { class: 'muted' }, 'Compiling…'));
  else if (c.failed) out.push(warn('The check failed: ' + c.failed));
  else if (c.error) out.push(warn('This program cannot be used:'), h('pre', { class: 'mono' }, c.error));
  else {
    out.push(h('p', {}, '✓ It compiles. It can refuse: ' + c.blocks.join(', ') + '.'));
    if (!c.match) out.push(warn('It does not seem to block the source event.'));
    const used = c.uses.filter(u => u.launches || u.accesses);
    if (used.length) out.push(h('p', {}, 'What it names was used on ' + name + ', from ' + stamp(c.from) + ' to ' + stamp(c.to) + ':'),
      h('ul', { class: 'mono' }, used.map(u => h('li', {}, u.path + ': ' + [u.launches && plural(u.launches, 'launch', 'launches'), u.accesses && plural(u.accesses, 'file access', 'file accesses')].filter(Boolean).join(', ')))));
  }
  if (why) out.push(warn(why));
  if (d.saveError) out.push(warn('Not applied: ' + d.saveError));
  box.replaceChildren(...out, h('div', { class: 'act' },
    h('label', {}, 'Duration ', h('select', { onchange: e => { d.minutes = +e.target.value; } }, LIVES.map(([m, n]) => h('option', { value: m, selected: m === d.minutes }, n)))), ' ',
    h('button', { class: 'primary', disabled: !valid || !!why || d.saving, onclick: () => applyProtection(d) }, 'Apply on ' + name), ' ',
    h('button', { onclick: () => download(draftTitle(d.text), d.text, '.c') }, 'Download (.c)'), ' ',
    h('button', { disabled: d.saving, onclick: () => (!d.edited || confirm('Replace the draft and your corrections?')) && startDraft(d) }, 'Generate again')));
}
async function applyProtection(d) {
  d.saving = true; d.saveError = '';
  paintCheck();
  try {
    await send('protect/apply', { ...d.origin, source: d.text, minutes: d.minutes });
    if (d === dr) dr = null;
    go({ view: 'machine', id: d.origin.host, ...clean, tab: 'protect' });
  } catch (e) { d.saving = false; if (e.name !== 'AbortError') d.saveError = e.message; paintCheck(); }
}
const STATES = { waiting: ['Waiting for the agent', 'muted'], active: ['Active', 'good'], error: ['Refused by the machine', 'bad'], removing: ['Being removed', 'muted'], removed: ['Removed', 'muted'], expired: ['Expired', 'muted'] };
const openProtections = new Set();
async function protectionsList(host, signal) {
  const l = await api('protections', { host }, signal), x = hostById(host), why = noProtect(x), now = Date.now() + skewNow;
  const over = p => p.state === 'removed' || p.state === 'expired';
  soon = online(x) && !why && l.some(p => p.state === 'waiting' || p.state === 'removing');
  const state = p => !over(p) && p.state !== 'waiting' && why ? h('span', { class: 'muted' }, 'Not in force')
    : p.state === 'active' && !online(x) ? h('span', { class: 'muted' }, 'Unknown, the machine is silent') : h('span', { class: STATES[p.state][1] }, STATES[p.state][0]);
  const remove = async p => {
    if (!confirm('Remove “' + p.title + '” from ' + x.label + '?')) return;
    try { await send('protect/remove', { id: p.id }); render(); } catch (e) { if (e.name !== 'AbortError') alert('Not removed: ' + e.message); }
  };
  const row = p => {
    const code = h('tr', { hidden: !openProtections.has(p.id) }, h('td', { colspan: 7 }, h('pre', { class: 'mono code' }, p.source)));
    const show = h('button', { 'aria-expanded': String(!code.hidden), onclick: () => { code.hidden = !code.hidden; openProtections[code.hidden ? 'delete' : 'add'](p.id); show.setAttribute('aria-expanded', String(!code.hidden)); } }, 'Code');
    return [h('tr', {}, h('td', { class: 'rule' }, p.title, p.error && h('div', { class: 'bad' }, cutText(p.error, 400))), h('td', { class: 'nw' }, state(p)), h('td', { class: 'num' }, num(p.blocked)), h('td', { class: 'nw' }, p.last ? when(p.last) : ''), h('td', { class: 'nw' }, when(p.created)),
      h('td', { class: 'nw' }, over(p) ? when(p.ended || p.expires) : p.state === 'removing' ? '' : p.expires ? 'in ' + dur(Math.max(0, p.expires - now)) : 'never'),
      h('td', { class: 'nw' }, show, ' ', h('button', { onclick: () => go({ ph: host, proc: p.proc, gen: '' }) }, 'Source event'), ' ', !over(p) && p.state !== 'removing' && h('button', { onclick: () => remove(p) }, 'Remove'))), code];
  };
  const table = (l, end) => h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, ['Protection', 'State', '#Refused', 'Last refusal', 'Created', end, ''].map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), l.map(row)));
  const live = l.filter(p => !over(p)), past = l.filter(over);
  return h('div', {}, why && warn(why),
    live.length ? table(live, 'Expires') : h('div', { class: 'empty' }, 'No eBPF protection on this machine.' + (ai && !why ? ' To create one, open a process and click “Generate an eBPF protection”, or “Block” next to a connection or a file.' : '')),
    past.length > 0 && [h('h3', {}, 'Past protections'), table(past, 'Ended')]);
}
const cutText = (t, n) => t.length > n ? t.slice(0, n) + '…' : t;

// ---- Sigma rules ----
const LEVELS = [['informational', 'Info'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']];
const levelRank = r => LEVELS.findIndex(l => l[0] === r.level);
const badge = r => h('span', { class: 'level l-' + (LEVELS[levelRank(r)]?.[0] || 'none') }, LEVELS[levelRank(r)]?.[1] || 'Not specified');
// What does not fit in the URL: the last result, the import, the run in progress.
const sg = { rules: [], run: null, busy: '', report: null, error: '', open: new Set() };
async function sigmaDo(what, f) {
  sg.busy = what; sg.error = '';
  render();
  try { await f(); } catch (e) { if (e.name === 'AbortError') return; sg.error = e.message; } finally { sg.busy = ''; }
  if (st.view === 'sigma') render();
}
const usable = r => r.support !== 'none';
function shownRules() {
  const words = (st.q || '').toLowerCase().split(/\s+/).filter(Boolean), min = LEVELS.findIndex(l => l[0] === st.level);
  return sg.rules.filter(r => levelRank(r) >= min && (st.kind !== 'made' || r.made || r.edited) && words.every(w => [r.title, r.description, r.uid, ...(r.tags || [])].join(' ').toLowerCase().includes(w)));
}
function runRules(rules) {
  const host = +$('#sigma-host').value, [from, to] = win().map(Math.round);
  return sigmaDo('run', async () => {
    const run = await send('sigma/run', { host, from, to, ids: rules.map(r => r.id) });
    sg.run = run; sg.report = null; sg.open.clear();
    if (st.view === 'sigma') go({ tab: 'results', rule: '', sh: host }, true);
  });
}
function importRules(files) {
  const f = new FormData();
  for (const x of files) f.append('file', x);
  return sigmaDo('import', async () => { sg.report = null; sg.report = await send('sigma/import', f); if (st.tab) go({ tab: '' }, true); });
}
const deleteRules = rules => sigmaDo('delete', async () => { await send('sigma/delete', { ids: rules.map(r => r.id) }); sg.report = null; if (st.rule) go({ rule: '' }, true); });

async function sigmaView(from, to, signal) {
  sg.rules = await api('sigma/rules', {}, signal);
  const shown = shownRules(), runnable = shown.filter(usable), tab = st.tab === 'results' ? 'results' : '';
  const seen = hosts.filter(x => x.lastSeen);
  const file = h('input', { type: 'file', multiple: true, accept: '.yml,.yaml,.zip', hidden: true, onchange: () => file.files.length && importRules(file.files) });
  const pick = h('button', { disabled: !!sg.busy, class: !sg.rules.length && 'primary', onclick: () => file.click() }, sg.busy === 'import' ? 'Importing…' : 'Import rules');
  return h('div', { class: 'page' },
    h('div', { class: 'head' }, h('h1', {}, 'Sigma rules'), h('span', { class: 'muted' }, sg.rules.length ? plural(sg.rules.length, 'rule') + ', ' + num(sg.rules.filter(usable).length) + ' applicable' : 'no rules yet')),
    sg.error && h('div', { class: 'warn', role: 'alert' }, sg.error),
    sg.report && importReport(sg.report),
    h('section', { class: 'panel run' },
      h('label', {}, 'Machine ', h('select', { id: 'sigma-host', onchange: e => go({ sh: e.target.value }, true) }, seen.map(x => h('option', { value: x.id, selected: x.id === +st.sh }, x.label)))),
      h('span', { class: 'muted' }, 'from ' + stamp(from) + ' to ' + stamp(to) + ' (time range selected above)'),
      h('button', { class: sg.rules.length > 0 && 'primary', disabled: !!sg.busy || !runnable.length || !seen.length, onclick: () => runRules(runnable) }, sg.busy === 'run' ? 'Running…' : 'Run ' + plural(runnable.length, 'rule')),
      pick, file),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, [['', 'Rules'], ['results', 'Results' + (sg.run ? ' (' + num(sg.run.hits.length) + ')' : '')]].map(([k, n]) =>
      h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ tab: k }) }, n))),
      tab ? runResult() : ruleList(shown, runnable)));
}
function importReport(r) {
  const parts = [r.added && num(r.added) + ' added', r.updated && num(r.updated) + ' updated', r.unchanged && num(r.unchanged) + ' already present', r.kept && num(r.kept) + ' kept', r.failed && num(r.failed) + ' rejected'].filter(Boolean);
  return h('div', { class: 'warn', role: 'status' }, h('div', {}, 'Import complete: ' + (parts.join(', ') || 'no rules for Linux') + '.'),
    r.kept > 0 && h('div', {}, plural(r.kept, 'rule edited here was not replaced', 'rules edited here were not replaced') + ': to go back to the version in the file, delete the rule and import it again.'),
    r.unusable > 0 && h('div', {}, plural(r.unusable, 'imported rule') + ' cannot be applied to the collected data; the Status column explains why.'),
    r.other > 0 && h('div', {}, plural(r.other, 'rule skipped', 'rules skipped') + ': written for a system other than Linux.'),
    r.errors.length > 0 && h('details', {}, h('summary', {}, r.errors.length < r.failed ? 'First ' + r.errors.length + ' rejections' : 'Rejections'), r.errors.map(e => h('div', {}, h('span', { class: 'mono' }, e.file), ': ' + e.error))));
}
const support = r => r.support === 'full' ? 'Applicable' : r.support === 'none' ? h('span', { class: 'muted' }, 'Not applicable: ' + r.reason)
  : ['Partial', h('div', { class: 'muted' }, 'without ' + r.missing.join(', ') + ', may miss some cases')];
function ruleList(shown, runnable) {
  if (!sg.rules.length) return h('div', { class: 'empty' }, 'Import .yml files, or a .zip archive containing them. The SigmaHQ project publishes thousands of rules; only those for Linux are kept. ',
    h('a', { href: 'https://github.com/SigmaHQ/sigma/releases/latest', target: '_blank', rel: 'noopener noreferrer' }, 'See the SigmaHQ archives'));
  const hint = 'Title, description, ATT&CK technique';
  const open = r => ({ class: 'click', tabindex: 0, onclick: () => getSelection().isCollapsed && go({ rule: r.id }), onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) go({ rule: r.id }); } });
  return h('div', {}, h('div', { class: 'filters' },
    h('input', { type: 'search', 'data-keep': 'q', placeholder: hint, 'aria-label': hint, value: st.q || '', oninput: e => { clearTimeout(typing); const v = e.target.value; typing = setTimeout(() => go({ q: v }, true), 300); } }),
    h('select', { 'aria-label': 'Severity', 'data-keep': 'level', onchange: e => go({ level: e.target.value }) }, [['', 'All severities'], ['low', 'Low and above'], ['medium', 'Medium and above'], ['high', 'High and above'], ['critical', 'Critical']].map(([k, n]) => h('option', { value: k, selected: k === (st.level || '') }, n))),
    (st.kind === 'made' || sg.rules.some(r => r.made || r.edited)) && h('select', { 'aria-label': 'Origin', 'data-keep': 'made', onchange: e => go({ kind: e.target.value }) }, [['', 'All origins'], ['made', 'Created or edited here']].map(([k, n]) => h('option', { value: k, selected: k === (st.kind || '') }, n))),
    h('span', { class: 'muted' }, plural(shown.length, 'rule') + ', ' + num(runnable.length) + ' applicable'),
    h('button', { class: 'end', disabled: !!sg.busy || !shown.length, onclick: () => confirm('Delete ' + plural(shown.length, 'rule') + ' from the server?') && deleteRules(shown) }, 'Delete these rules')),
    shown.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Rule', 'Source', 'Status', ''].map(c => h('th', {}, c)))),
      h('tbody', {}, shown.map(r => h('tr', open(r), h('td', {}, badge(r)), h('td', { class: 'rule' }, r.title, r.made && [' ', h('span', { class: 'level', title: 'Created here with ' + r.made }, 'Created here')], r.edited && [' ', h('span', { class: 'level' }, 'Edited')], h('div', { class: 'muted' }, r.description)), h('td', { class: 'nw' }, r.source), h('td', { class: 'state' }, support(r)),
        h('td', {}, usable(r) && h('button', { disabled: !!sg.busy, 'aria-label': 'Run ' + r.title, onclick: e => { e.stopPropagation(); runRules([r]); } }, 'Run'))))))) : h('div', { class: 'empty' }, 'No rule matches this filter.'));
}
function runResult() {
  const x = sg.run;
  if (!x) return h('div', { class: 'empty' }, 'No run yet. Choose a machine and a time range, then run the rules.');
  const hits = x.hits.map(t => ({ ...t, r: sg.rules.find(r => r.id === t.rule) })).filter(t => t.r).sort((a, b) => levelRank(b.r) - levelRank(a.r) || b.total - a.total);
  const seen = [x.procs > 0 && plural(x.procs, 'program launch', 'program launches'), x.conns > 0 && plural(x.conns, 'connection'), x.files > 0 && plural(x.files, 'file access', 'file accesses')].filter(Boolean).join(', ');
  return h('div', {}, h('p', {}, h('b', {}, hits.length ? plural(hits.length, 'rule matched', 'rules matched') : 'No rule matched'), ' on ' + hostName(x.host) + ', from ' + stamp(x.from) + ' to ' + stamp(x.to) + '. ',
    h('span', { class: 'muted' }, plural(x.rules, 'rule') + ' run' + (seen ? ' against ' + seen : ', but there is no collected data to examine in this time range') + '.')),
    hits.map(t => h('details', { class: 'hit-rule', open: sg.open.has(t.rule), ontoggle: e => sg.open[e.target.open ? 'add' : 'delete'](t.rule) },
      h('summary', {}, badge(t.r), h('span', { class: 'grow' }, t.r.title), h('span', { class: 'num' }, plural(t.total, 'event'))),
      h('p', {}, t.r.description, ' ', h('button', { onclick: () => go({ rule: t.rule }) }, 'Show rule')),
      t.r.falsePositives?.length > 0 && h('p', { class: 'muted' }, 'Possible false positives: ' + t.r.falsePositives.join('; ')),
      t.total > (t.procs || t.conns || t.files).length && h('p', { class: 'muted' }, 'The ' + (t.procs || t.conns || t.files).length + ' most recent:'),
      h('div', { class: 'scroll' }, t.procs ? h('table', {}, h('tr', {}, ['Start', 'PID', 'User', 'Command', 'Result'].map(c => h('th', { class: c === 'PID' && 'num' }, c))),
        t.procs.map(p => h('tr', opener(p.host, p.id), h('td', { class: 'nw' }, stamp(p.start)), h('td', { class: 'num' }, p.pid), h('td', { class: 'nw' }, p.user, p.login && p.login !== p.user && h('span', { class: 'muted' }, ' (' + p.login + ')')), h('td', { class: 'cmd mono' }, h('span', { title: p.cmd }, p.cmd)), h('td', { class: 'nw' }, result(p)))))
        : t.files ? h('table', {}, h('tr', {}, fileCols(false, true).filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), t.files.map(fileRow(false, true)))
        : h('table', {}, h('tr', {}, connCols(false).filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), t.conns.map(connRow(false)))))));
}
// ---- editing a rule stored on the server ----
// Like a draft, the text being edited survives closing the panel.
let ed = null;
function editRule(r, source) {
  if (ed?.edited && ed.id !== r.id && !confirm('Discard the changes to “' + ed.title + '”?')) return;
  ed = { id: r.id, title: r.title, imported: !r.made, text: source };
  editDrawer();
}
function editDrawer() {
  const d = ed, id = 'edit' + d.id, host = +$('#sigma-host')?.value || 0, when = [st.from, st.to, st.r].join();
  if ($('.drawer')?.dataset.id !== id) {
    showDrawer(id, 'Edit rule', () => go({ rule: '' }), h('div', { class: 'edit' }, h('h2', {}, 'Edit rule'),
      d.imported && h('p', { class: 'muted' }, 'Imported rule: once edited here, a later import will no longer replace it.'),
      editor(d, paintEdit, () => d === ed && check(d, { host: d.host }, paintEdit)), h('div', { id: 'edit-check', role: 'status' })));
  } else if (d.check && d.host === host && d.when === when) return;
  d.host = host; d.when = when;
  check(d, { host }, paintEdit);
}
function stopEdit() {
  ed.ctl?.abort(); clearTimeout(ed.typing);
  ed = null;
  render();
}
async function saveEdit(d) {
  d.saving = true; d.saveError = '';
  paintEdit();
  try {
    await send('sigma/save', { rule: d.id, source: d.text });
    if (d === ed) stopEdit();
  } catch (e) { d.saving = false; if (e.name !== 'AbortError') d.saveError = e.message; paintEdit(); }
}
function paintEdit() {
  const box = $('#edit-check'), d = ed;
  if (!box || !d || $('.drawer').dataset.id !== 'edit' + d.id) return;
  const { out, valid } = checkResult(d.check, d.host, false);
  box.replaceChildren(...out, ...(d.saveError ? [warn('Not saved: ' + d.saveError)] : []),
    h('div', { class: 'act' }, h('button', { class: 'primary', disabled: !valid || !d.edited || d.saving, onclick: () => saveEdit(d) }, 'Save changes'), ' ',
      h('button', { disabled: d.saving, onclick: () => (!d.edited || confirm('Discard your changes?')) && stopEdit() }, 'Cancel')));
}
async function ruleDrawer(signal) {
  const close = () => go({ rule: '' }), r = sg.rules.find(x => x.id === +st.rule);
  if (r && ed?.id === r.id) return editDrawer();
  let body = [h('p', { class: 'muted' }, 'This rule is no longer on the server.')];
  if (r) {
    const { source } = await api('sigma/source', { id: r.id }, signal);
    const list = (n, l, f = x => x) => l?.length > 0 && [n, l.map(x => h('div', {}, f(x)))];
    const url = x => /^https?:\/\//.test(x) ? h('a', { href: x, target: '_blank', rel: 'noopener noreferrer' }, x) : x;
    body = [h('h2', {}, r.title), h('p', {}, badge(r)), h('p', {}, r.description),
      h('dl', {}, [['Status', support(r)], ['Source', r.source], ['Author', r.author], ['License', r.license], ['Maturity', r.status], list('Tags', r.tags), list('False positives', r.falsePositives), list('References', r.references, url), r.made ? ['Created here', stamp(r.imported) + ', with ' + r.made] : ['Imported', stamp(r.imported)], r.edited && ['Edited here', stamp(+r.edited)]]
        .filter(x => x && x[1]).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'act' }, usable(r) && h('button', { class: 'primary', disabled: !!sg.busy, onclick: () => runRules([r]) }, 'Run this rule'), ' ', h('button', { onclick: () => editRule(r, source) }, 'Edit'), ' ', h('button', { onclick: () => download(r.title, source) }, 'Download (.yml)'), ' ', h('button', { disabled: !!sg.busy, onclick: () => deleteRules([r]) }, 'Delete')),
      h('pre', { class: 'mono' }, source)];
  }
  showDrawer(st.rule, 'Rule details', close, body);
}
addEventListener('keydown', e => { if (e.key === 'Escape' && authorOpen) { closeAuthor(); $('.author summary')?.focus(); } else if (e.key === 'Escape' && (st.proc || st.rule)) go(st.gen ? { gen: '' } : st.proc ? { proc: '', ph: '' } : { rule: '' }); });
addEventListener('hashchange', () => render());
render();
