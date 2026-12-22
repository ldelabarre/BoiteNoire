'use strict';
// ---- outils ----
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
// Tout texte passe par des nœuds texte : les lignes de commande affichées
// viennent de machines qu'on ne contrôle pas forcément.
const h = (t, p, ...k) => make(document.createElement(t), p, k);
const s = (t, p, ...k) => make(document.createElementNS(SVG, t), p, k);

const nf = new Intl.NumberFormat('fr-FR');
const num = n => nf.format(n);
function bytes(n) {
  const u = ['o', 'ko', 'Mo', 'Go', 'To'];
  let i = 0;
  while (n >= 1000 && i < 4) { n /= 1000; i++; }
  return (i && n < 10 ? n.toFixed(1).replace('.', ',') : Math.round(n)) + ' ' + u[i];
}
function dur(ms) {
  if (ms < 1000) return ms + ' ms';
  const x = ms / 1000;
  if (x < 60) return x.toFixed(x < 10 ? 1 : 0).replace('.', ',') + ' s';
  if (x < 3600) return Math.floor(x / 60) + ' min ' + Math.floor(x % 60) + ' s';
  if (x < 86400) return Math.floor(x / 3600) + ' h ' + Math.floor(x % 3600 / 60) + ' min';
  return Math.floor(x / 86400) + ' j ' + Math.floor(x % 86400 / 3600) + ' h';
}
const date = (t, o) => new Date(t).toLocaleString('fr-FR', o);
const clock = t => date(t, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const stamp = t => date(t, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const when = t => new Date(t).toDateString() === new Date().toDateString() ? clock(t) : stamp(t);
const local = t => new Date(t - new Date(t).getTimezoneOffset() * 60000).toISOString().slice(0, 19);
const plural = (n, w, p) => num(n) + ' ' + (n > 1 ? p || w + 's' : w);

async function api(path, params, signal) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) if (v !== '' && v != null) q.set(k, v);
  return answer(await fetch('/api/' + path + '?' + q, { signal }));
}
const send = async (path, body) => answer(await fetch('/api/' + path, { method: 'POST', body: body instanceof FormData ? body : JSON.stringify(body) }));
async function answer(r) {
  const j = await r.json().catch(() => ({ error: 'réponse illisible' }));
  if (r.status === 401) { login(); throw new DOMException('', 'AbortError'); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// ---- état : tout est dans l'adresse, pour les liens et le bouton Précédent ----
const RANGES = [['15m', '15 min', 9e5], ['1h', '1 h', 36e5], ['6h', '6 h', 216e5], ['24h', '24 h', 864e5], ['7d', '7 j', 6048e5]];
let st = {}, hosts = [], ai = '', skewNow = 0, timer, ctl, lastView = '';
function read() {
  const [path, q] = location.hash.slice(1).split('?');
  const p = Object.fromEntries(new URLSearchParams(q || ''));
  const [, view, id] = (path || '/carte').split('/');
  st = { ...p, view: view || 'carte', id: +id || 0 };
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

// ---- cadre ----
function login(msg) {
  clearTimeout(timer);
  lastView = '';
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true, 'aria-label': 'Mot de passe', placeholder: 'Mot de passe' });
  const out = h('div', { class: 'bad', role: 'alert' }, msg || '');
  $('#app').replaceChildren(h('form', {
    class: 'login panel', onsubmit: async e => {
      e.preventDefault();
      const r = await fetch('/api/login', { method: 'POST', body: JSON.stringify({ password: pw.value }) });
      if (r.ok) return render();
      out.textContent = (await r.json()).error;
      pw.select();
    }
  }, h('h1', {}, 'Boîte noire'), pw, h('button', { class: 'primary' }, 'Se connecter'), out));
  pw.focus();
}

// L'en-tête est reconstruit à chaque actualisation : l'état ouvert vit donc ici.
let authorOpen = false;
function author() {
  const out = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
  return h('details', { class: 'author', open: authorOpen, ontoggle: e => { if (e.target.isConnected) authorOpen = e.target.open; } },
    h('summary', { 'data-keep': 'author' }, 'Auteur'),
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
  const a = h('input', { type: 'datetime-local', step: 1, 'aria-label': 'Début', value: local(from) });
  const b = h('input', { type: 'datetime-local', step: 1, 'aria-label': 'Fin', value: local(to) });
  const apply = () => { const x = +new Date(a.value), y = +new Date(b.value); if (x < y) go({ from: x, to: y }); };
  a.addEventListener('change', apply); b.addEventListener('change', apply);
  return h('header', {},
    h('a', { class: 'brand', href: link({ view: 'carte', ...clean }) }, h('img', { src: 'icon.svg', alt: '' }), 'Boîte noire'),
    author(),
    h('nav', {}, h('a', { href: link({ view: 'carte', ...clean }), class: st.view === 'carte' && 'on' }, 'Carte'),
      h('a', { href: link({ view: 'recherche', ...clean }), class: st.view === 'recherche' && 'on' }, 'Recherche'),
      h('a', { href: link({ view: 'sigma', ...clean, sh: st.view === 'machine' ? st.id : '' }), class: st.view === 'sigma' && 'on' }, 'Règles Sigma'),
      st.view === 'machine' && h('a', { class: 'on', href: link({}) }, hostName(st.id))),
    h('div', { class: 'time' },
      h('div', { class: 'seg' }, RANGES.map(([k, n]) => h('button', { class: !st.from && st.r === k && 'on', onclick: () => go({ r: k }) }, n))),
      h('button', { title: 'Période précédente', 'aria-label': 'Période précédente', onclick: () => shift(-1) }, '‹'), a, '–', b,
      h('button', { title: 'Période suivante', 'aria-label': 'Période suivante', onclick: () => shift(1) }, '›'),
      h('button', { onclick: async () => { await fetch('/api/logout', { method: 'POST' }); login(); } }, 'Quitter')));
}

// Version du serveur qui a fourni cette page, connue à la première réponse.
let version;
async function render(auto) {
  clearTimeout(timer);
  ctl?.abort();
  const { signal } = ctl = new AbortController();
  read();
  tip();
  try {
    const x = await api('hosts', {}, signal);
    // Le serveur a été mis à jour : un onglet resté ouvert garderait l'ancienne interface.
    if ((version ??= x.version) !== x.version) return location.reload();
    hosts = x.hosts; ai = x.ai || ''; skewNow = x.now - Date.now();
    const [from, to] = win();
    const view = { machine: machineView, recherche: searchView, sigma: sigmaView }[st.view] || mapView;
    // Un rafraîchissement ne touche pas à ce que la personne est en train de saisir.
    const main = await view(from, to, signal);
    if (signal.aborted) return;
    const f = document.activeElement, keep = f?.dataset?.keep, pos = f?.selectionStart, y = scrollY;
    if (!(auto && f?.type === 'datetime-local')) {
      // Le panneau de droite reste en place : on y lit, on y écrit peut-être.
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
    const box = h('div', { class: 'err', role: 'alert' }, 'Impossible de charger les données : ' + e.message);
    $('main') ? $('main').prepend(box) : $('#app').replaceChildren(box);
  }
  // La page des règles ne montre rien de vivant : la redessiner ne ferait que gêner.
  if (!st.from && !signal.aborted && st.view !== 'sigma') timer = setTimeout(() => dragging ? render.later = true : render(true), 10000);
}
let dragging = false;

function tip(e, ...kids) {
  const t = $('#tip');
  if (!e) { t.hidden = true; return; }
  t.replaceChildren(...kids.flat().filter(Boolean));
  t.hidden = false;
  const r = t.getBoundingClientRect();
  t.style.left = Math.min(e.clientX + 14, innerWidth - r.width - 8) + 'px';
  t.style.top = (e.clientY + 14 + r.height > innerHeight ? e.clientY - r.height - 10 : e.clientY + 14) + 'px';
}

// ---- noms DNS ----
// Le nom vient du propriétaire de l'adresse : l'adresse reste toujours à côté.
// La fin d'un nom en dit plus que son début, c'est elle qu'on garde.
const UNSURE = 'Nom non confirmé : il est annoncé par le propriétaire de l’adresse, mais ne ramène pas à elle.';
const short = (n, max) => n.length > max ? '…' + n.slice(1 - max) : n;
const dnsName = (d, max = 48) => h('span', { title: d.name + (d.sure ? '' : '\n' + UNSURE) }, short(d.name, max), !d.sure && h('span', { class: 'muted' }, ' (non confirmé)'));

// ---- carte ----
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
    const k = top.has(ip) ? 'x' + ip : 'autres';
    if (!nodes.has(k)) nodes.set(k, { id: k, ip: k === 'autres' ? null : ip, dns: k === 'autres' ? null : dns, name: k === 'autres' ? (weight.size - top.size) + ' autres adresses' : dns?.name || ip });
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

// Disposition par forces, calculée d'un coup. Les positions connues ne bougent
// pas : la carte reste reconnaissable d'un rafraîchissement à l'autre.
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
  const svg = s('svg', { role: 'img', 'aria-label': 'Carte des échanges entre machines' }), side = h('aside', { class: 'side' });
  const pairs = new Set(g.edges.map(e => e.id));

  function geom(e) {
    const a = by[e.a], b = by[e.b], bend = pairs.has(e.b + '>' + e.a) ? 26 : 0;
    const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
    const cx = (a.x + b.x) / 2 - dy / d * bend * 2, cy = (a.y + b.y) / 2 + dx / d * bend * 2;
    const edgeAt = (n, tx, ty, gap) => { // bord du nœud, en direction du point de contrôle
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
        s('text', { y: n.host ? 4.5 : 21 }, n.dns ? short(n.name, 32) + (n.dns.sure ? '' : ' (non confirmé)') : n.name), n.dns && s('text', { y: 34 }, n.ip));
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
      e.fails > 0 && h('span', { class: 'bad' }, plural(e.fails, 'échec')), h('span', { class: 'num' }, bytes(e.out + e.back)));
  }
  const show = (...k) => side.replaceChildren(...k.flat().filter(Boolean));
  function panel() {
    const n = by[sel], e = g.edges.find(x => x.id === sel);
    if (n) {
      const out = g.edges.filter(x => x.a === n.id), inn = g.edges.filter(x => x.b === n.id);
      show(h('h2', {}, n.name), dnsLine(n),
        n.host && h('div', { class: 'muted' }, hostLine(n.host)),
        h('div', { class: 'act' }, n.host ? h('button', { class: 'primary', onclick: () => go({ view: 'machine', id: n.host.id }) }, 'Explorer cette machine')
          : n.ip && h('button', { onclick: () => go({ view: 'recherche', ...clean, tab: 'conns', peerIP: n.ip }) }, 'Voir ses connexions')),
        out.length > 0 && h('h3', {}, 'Se connecte à'), ...out.map(x => edgeRow(x, n.id)),
        inn.length > 0 && h('h3', {}, 'Reçoit des connexions de'), ...inn.map(x => edgeRow(x, n.id)),
        !out.length && !inn.length && h('p', { class: 'muted' }, 'Aucun échange avec une autre machine sur cette période.'));
    } else if (e) {
      const a = by[e.a], b = by[e.b], from = a.host || b.host;
      show(h('h2', {}, a.name + ' → ' + b.name), dnsLine(a), dnsLine(b),
        h('dl', {}, h('dt', {}, 'Connexions'), h('dd', {}, num(e.conns), e.fails > 0 && h('span', { class: 'bad' }, ' dont ' + plural(e.fails, 'échec'))),
          h('dt', {}, 'Vers ' + (b.ip || b.name)), h('dd', {}, bytes(e.out)), h('dt', {}, 'Vers ' + (a.ip || a.name)), h('dd', {}, bytes(e.back))),
        (a.host && b.host || (a.host ? b : a).ip) && h('div', { class: 'act' }, h('button', { class: 'primary', onclick: () => go({ view: 'machine', id: from.id, ...clean, tab: 'conns', kind: a.host ? 'out' : 'in', ...(a.host && b.host ? { peer: b.host.id } : { peerIP: (a.host ? b : a).ip }) }) }, 'Voir ces connexions')),
        h('h3', {}, 'Services'),
        h('table', {}, h('tr', {}, h('th', {}, 'Port'), h('th', {}, 'Programme'), h('th', { class: 'num' }, 'Connexions'), h('th', { class: 'num' }, 'Volume')),
          e.ports.map(p => h('tr', {}, h('td', {}, portName(p)), h('td', {}, p.comm), h('td', { class: 'num' + (p.fails && p.fails >= p.conns ? ' bad' : '') }, num(p.conns)), h('td', { class: 'num' }, bytes(p.bytes))))));
    } else {
      show(h('h2', {}, plural(hosts.length, 'machine')),
        h('p', { class: 'muted' }, 'Cliquez une machine ou un lien pour le détail, double-cliquez une machine pour l’explorer.'),
        ...hosts.map(x => h('button', { class: 'row', onclick: () => pick('h' + x.id) }, h('span', { class: 'dot' + (online(x) ? '' : ' off') }), h('span', { class: 'grow' }, x.label, h('div', { class: 'muted' }, x.lastSeen ? x.os : 'jamais connectée')),
          !online(x) && x.lastSeen > 0 && h('span', { class: 'muted' }, 'muette depuis ' + dur(Date.now() + skewNow - x.lastSeen)))),
        !hosts.length && h('p', {}, 'Inscrivez une première machine sur le serveur : ', h('span', { class: 'mono' }, 'bn-server agent add NOM')));
    }
  }
  const main = h('div', { class: 'map' }, h('div', { class: 'stage' },
    h('div', { class: 'tools' }, h('button', { class: st.ext !== '0' && 'on', 'aria-pressed': String(st.ext !== '0'), onclick: () => { viewBox = null; go({ ext: st.ext === '0' ? '' : '0' }); } }, 'Adresses extérieures'),
      h('button', { onclick: () => { pos = {}; viewBox = null; render(); } }, 'Réorganiser')), svg,
    h('div', { class: 'key' }, 'La flèche va du client vers le serveur, son épaisseur suit le volume échangé. Trait rouge pointillé : toutes les connexions ont échoué.')), side);
  main.after = () => { frame(); draw(); panel(); };
  return main;
}
const label = n => n.dns ? n.name + ' (' + n.ip + (n.dns.sure ? '' : ', nom non confirmé') + ')' : n.name;
const dnsLine = n => n.dns && h('div', { class: 'muted' }, n.ip, !n.dns.sure && h('div', {}, UNSURE));
const edgeTip = (e, by) => [h('div', {}, label(by[e.a]) + ' → ' + label(by[e.b])), h('div', {}, 'Connexions', h('b', {}, num(e.conns))), e.fails > 0 && h('div', { class: 'bad' }, 'Échecs', h('b', {}, num(e.fails))),
  h('div', {}, 'Volume', h('b', {}, bytes(e.out + e.back))), h('div', { class: 'muted' }, e.ports.slice(0, 4).map(portName).join(', '))];
const hostLine = x => [x.os, 'Linux ' + x.kernel, x.cpus + ' CPU', bytes(x.memKB * 1024) + ' de mémoire', (x.addrs || []).slice(0, 4).join(', ')].filter(Boolean).join(' · ');

// ---- machine ----
async function machineView(from, to, signal) {
  const x = hostById(st.id);
  if (!x) return h('div', { class: 'empty' }, 'Cette machine n’existe pas.');
  if (!x.lastSeen) return h('div', { class: 'empty' }, 'Cette machine est inscrite, mais son agent ne s’est encore jamais connecté.');
  const tab = st.tab || 'procs';
  const [tl, body] = await Promise.all([api('timeline', { host: x.id, from, to, n: 120 }, signal), tabBody(tab, x.id, from, to, signal)]);
  const TABS = [['procs', 'Processus et commandes'], ['conns', 'Connexions'], ['files', 'Fichiers'], ['listen', 'Ports en écoute']];
  return h('div', { class: 'page' },
    h('div', { class: 'head' }, h('h1', {}, x.label), x.name && x.name !== x.label && h('span', {}, x.name), h('span', { class: 'muted' }, hostLine(x))),
    (!online(x) || x.lost > 0 || x.missing || Math.abs(x.skew) > 5000) && h('div', { class: 'warn' },
      !online(x) && h('div', {}, 'Muette depuis ' + dur(Date.now() + skewNow - x.lastSeen) + ' (dernières données : ' + stamp(x.lastSeen) + ').'),
      x.missing && h('div', {}, 'Son noyau ne permet pas de collecter : ' + x.missing.join(', ') + '.'),
      x.lost > 0 && h('div', {}, plural(x.lost, 'événement perdu', 'événements perdus') + ' depuis l’inscription : la machine en produisait trop vite.'),
      Math.abs(x.skew) > 5000 && h('div', {}, 'Son horloge a ' + dur(Math.abs(x.skew)) + (x.skew > 0 ? ' d’avance' : ' de retard') + ' sur le serveur : la chronologie est décalée d’autant.')),
    h('section', { class: 'panel charts' }, h('div', { class: 'bar' }, h('span', { class: 'muted' }, 'Glissez sur un graphique pour zoomer sur une période.'),
      h('button', { onclick: () => go({ from: Math.round(from - (to - from) / 2), to: Math.round(Math.min(to + (to - from) / 2, Math.max(to, Date.now() + skewNow))) }) }, 'Dézoomer')),
      chart(tl, from, to, 'Charge', [['cpu', 'CPU', 'blue'], ['mem', 'Mémoire', 'orange']], 'line'),
      chart(tl, from, to, 'Programmes lancés', [['execs', 'Programmes', 'blue']], 'bar'),
      chart(tl, from, to, 'Connexions ouvertes', [['in', 'Entrantes', 'blue'], ['out', 'Sortantes', 'aqua'], ['fails', 'Échouées', 'crit']], 'bar', !x.files || x.files === 'off'),
      x.files && x.files !== 'off' && chart(tl, from, to, 'Fichiers', [['mods', 'Modifiés', 'blue'], ['reads', x.files === 'all' ? 'Lus' : 'Lectures sensibles', 'orange']], 'bar', true)),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, TABS.map(([k, n]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ ...clean, tab: k }) }, n))), body));
}

function nice(m) { const p = 10 ** Math.floor(Math.log10(m || 1)); return Math.max(1, [1, 2, 5, 10].find(k => k * p >= m) * p); }
function ticks(from, to) {
  const steps = [1e3, 5e3, 1e4, 3e4, 6e4, 3e5, 6e5, 18e5, 36e5, 108e5, 216e5, 432e5, 864e5, 1728e5, 6048e5], st = steps.find(x => (to - from) / x <= 8) || 6048e5;
  const off = new Date(from).getTimezoneOffset() * 60000, out = [];
  for (let t = Math.ceil((from - off) / st) * st + off; t <= to; t += st) out.push([t, st >= 864e5 ? date(t, { day: '2-digit', month: '2-digit' }) : date(t, { hour: '2-digit', minute: '2-digit', ...(st < 6e4 && { second: '2-digit' }) })]);
  return out;
}
function chart(tl, from, to, title, series, kind, axis) {
  const W = 1000, L = 44, H = kind === 'line' ? 90 : 70, B = tl.buckets, hh = H + (axis ? 20 : 4);
  const max = kind === 'line' ? 100 : nice(Math.max(...B.map(b => series.reduce((a, [k]) => a + b[k], 0))));
  const svg = s('svg', { viewBox: `0 0 ${W} ${hh}`, height: hh, role: 'img', 'aria-label': title });
  // La largeur réelle n'est connue qu'une fois affichée : on dessine alors.
  const paint = w => {
    if (!w) return;
    const X = t => L + (t - from) / (to - from) * (w - L - 4), Y = v => H - v / max * (H - 8);
    svg.setAttribute('viewBox', `0 0 ${w} ${hh}`);
    const kids = [0, max / 2, max].map(v => (v === max / 2 && v % 1) ? null : [s('line', { class: 'g', x1: L, x2: w - 4, y1: Y(v), y2: Y(v) }), s('text', { x: L - 6, y: Y(v) + 4, 'text-anchor': 'end' }, num(v) + (kind === 'line' ? ' %' : ''))]);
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
      tip(e, h('div', { class: 'muted' }, when(b.t) + ' – ' + clock(b.t + tl.step)), series.map(([k, n, c]) => h('div', {}, h('i', { class: 'dot c-' + c }), n, h('b', {}, b[k] == null ? 'pas de donnée' : kind === 'line' ? Math.round(b[k]) + ' %' : num(b[k])))));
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

// ---- listes ----
let typing;
function filters(kinds, hint, total, max) {
  return h('div', { class: 'filters' },
    h('input', { type: 'search', 'data-keep': 'q', placeholder: hint, 'aria-label': hint, value: st.q || '', oninput: e => { clearTimeout(typing); const v = e.target.value; typing = setTimeout(() => go({ q: v }, true), 300); } }),
    h('select', { 'aria-label': 'Filtre', 'data-keep': 'kind', onchange: e => go({ kind: e.target.value }) }, kinds.map(([k, n]) => h('option', { value: k, selected: k === (st.kind || '') }, n))),
    (st.peer || st.peerIP) && h('span', { class: 'chip' }, 'avec ' + (st.peer ? hostName(+st.peer) : st.peerIP), h('button', { 'aria-label': 'Retirer ce filtre', onclick: () => go({ peer: '', peerIP: '' }) }, '×')),
    h('span', { class: 'muted' }, total >= max ? 'plus de ' + num(max) + ' résultats' : plural(total, 'résultat')));
}
async function list(path, params, cols, row, kinds, hint, signal) {
  const page = 200, r = await api(path, { ...params, limit: page }, signal);
  const body = h('tbody', {}, r.rows.map(row));
  let n = r.rows.length;
  const more = h('button', { class: 'more', hidden: n >= r.total, onclick: async () => {
    more.disabled = true;
    clearTimeout(timer); // sinon le rafraîchissement replierait la liste
    try { const x = await api(path, { ...params, limit: page, offset: n }); body.append(...x.rows.map(row)); n += x.rows.length; more.hidden = !x.rows.length || n >= r.total; } finally { more.disabled = false; }
  } }, 'Afficher la suite');
  return h('div', {}, filters(kinds, hint, r.total, r.max),
    r.total ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', ''))))), body)) : h('div', { class: 'empty' }, 'Rien sur cette période.'), more);
}
const opener = (host, id) => ({ class: 'click', tabindex: 0, onclick: () => getSelection().isCollapsed && go({ ph: host, proc: id, gen: '' }), onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) go({ ph: host, proc: id, gen: '' }); } });
function result(p) {
  if (p.oom) return h('span', { class: 'bad' }, 'tué, mémoire épuisée');
  if (!p.end) return h('span', { class: 'muted' }, 'en cours');
  if (p.guess) return h('span', { class: 'muted' }, 'fin inconnue');
  if (p.signal) return h('span', { class: 'bad' }, 'signal ' + p.signal);
  return p.code ? h('span', { class: 'bad' }, 'code ' + p.code) : 'ok';
}
function life(x, from, to, bad) {
  const a = Math.max(0, (x.start - from) / (to - from)) * 110, b = Math.min(1, ((x.end || to) - from) / (to - from)) * 110;
  return s('svg', { class: 'life', viewBox: '0 0 110 14' }, s('rect', { y: 5, width: 110, height: 4, rx: 2 }), s('rect', { class: 'v' + (bad ? ' bad' : ''), x: Math.min(a, 107), y: 3, width: Math.max(b - a, 3), height: 8, rx: 1.5 }));
}
const machineCell = (all, id) => all && h('td', { class: 'nw' }, hostName(id));
function procsList(host, from, to, signal) {
  const all = !host;
  return list('procs', { host, from, to, q: st.q, kind: st.kind ?? '' }, [all && 'Machine', 'Début', 'Présence', '#Durée', '#PID', 'Utilisateur', 'Commande', 'Résultat'], p =>
    h('tr', opener(p.host, p.id), machineCell(all, p.host), h('td', { class: 'nw' }, when(p.start)), h('td', {}, life(p, from, to, p.code || p.signal || p.oom)), h('td', { class: 'num' }, p.end ? dur(p.end - p.start) : ''), h('td', { class: 'num' }, p.pid),
      h('td', { class: 'nw' }, p.user, p.login && p.login !== p.user && h('span', { class: 'muted' }, ' (' + p.login + ')')), h('td', { class: 'cmd mono' }, h('span', { title: p.cmd }, p.cmd || '[' + p.comm + ']')), h('td', { class: 'nw' }, result(p))),
    [['', 'Tous les processus'], ['exec', 'Programmes lancés'], ['failed', 'En échec']], 'Commande, utilisateur, service, PID', signal);
}
const ap = (a, p) => (a.includes(':') ? '[' + a + ']' : a) + ':' + p;
function connRow(all, from, to) {
  return c => h('tr', c.proc ? opener(c.host, c.proc) : {}, machineCell(all, c.host), h('td', { class: 'nw' }, c.existing ? 'avant ' : '', when(c.start)), from && h('td', {}, life(c, from, to, c.failed)), h('td', { class: 'num' }, c.end ? dur(c.end - c.start) : ''),
    h('td', { class: 'nw' }, c.in ? '← reçue' : '→ émise'), h('td', { class: 'nw' }, c.peer || c.name ? [c.peer ? hostName(c.peer) : dnsName(c.name), h('span', { class: 'muted' }, ' ' + c.raddr)] : c.raddr), h('td', { class: 'nw' }, portName({ port: c.in ? c.lport : c.rport, proto: c.proto })),
    h('td', { class: 'nw' }, c.comm, c.pid > 0 && h('span', { class: 'muted' }, ' ' + c.pid)), h('td', { class: 'num' }, bytes(c.tx)), h('td', { class: 'num' }, bytes(c.rx)),
    h('td', { class: 'nw' }, c.failed ? h('span', { class: 'bad' }, c.err) : !c.end ? h('span', { class: 'muted' }, 'ouverte') : c.guess ? h('span', { class: 'muted' }, 'fin inconnue') : 'fermée'));
}
const connCols = (all, wide) => [all && 'Machine', 'Début', wide && 'Présence', '#Durée', 'Sens', 'Distant', 'Service', 'Programme', '#Émis', '#Reçu', 'État'];
function connsList(host, from, to, signal) {
  return list('conns', { host, from, to, q: st.q, kind: st.kind, peer: st.peer, peerIP: st.peerIP }, connCols(!host, true), connRow(!host, from, to),
    [['', 'Toutes les connexions'], ['out', 'Émises'], ['in', 'Reçues'], ['failed', 'Échouées']], 'Adresse, nom DNS, port, programme, PID', signal);
}
const OPS = { create: ['Créé'], write: ['Écrit'], rename: ['Renommé'], delete: ['Supprimé', 'bad'], read: ['Lu', 'muted'] };
const baseName = p => p.slice(p.lastIndexOf('/', p.length - 2) + 1);
// Le dossier est en retrait : le nom du fichier se lit d'abord.
function fileCell(f) {
  const group = f.path.endsWith('/'), name = baseName(f.path);
  return h('td', { class: 'path mono' }, h('div', { title: f.path }, h('span', { class: 'dir' }, f.path.slice(0, f.path.length - name.length)), h('span', { class: 'name' }, name)),
    group && h('div', { class: 'muted' }, 'autres fichiers de ce dossier, regroupés'),
    f.old && h('div', { class: 'muted' }, (f.op === 'rename' ? 'avant : ' : 'lien vers ') + f.old));
}
const fileCols = (all, who) => [all && 'Machine', 'Heure', 'Accès', '#Fois', 'Fichier', who && 'Programme', who && 'Utilisateur'];
function fileRow(all, who) {
  return f => h('tr', who && f.proc ? opener(f.host, f.proc) : {}, machineCell(all, f.host), h('td', { class: 'nw', title: f.end > f.start ? 'jusqu’à ' + when(f.end) : null }, when(f.start)),
    h('td', { class: 'nw ' + (OPS[f.op]?.[1] || '') }, OPS[f.op]?.[0] || f.op), h('td', { class: 'num' }, num(f.count)), fileCell(f),
    who && h('td', { class: 'nw' }, f.comm, f.pid > 0 && h('span', { class: 'muted' }, ' ' + f.pid)), who && h('td', { class: 'nw' }, f.user));
}
function filesList(host, from, to, signal) {
  const x = hostById(host);
  if (x && !x.files) return h('div', { class: 'empty' }, 'L’agent de cette machine ne collecte pas encore les accès aux fichiers : mettez-le à jour.');
  const off = x?.files === 'off' && h('p', { class: 'muted' }, 'La collecte des fichiers est désactivée sur cette machine (BN_FILES=0 dans son agent.conf).');
  const l = list('files', { host, from, to, q: st.q, kind: st.kind }, fileCols(!host, true), fileRow(!host, true),
    [['', 'Tous les accès'], ['mods', 'Modifications'], ['create', 'Créations'], ['write', 'Écritures'], ['rename', 'Renommages'], ['delete', 'Suppressions'], ['read', 'Lectures']], 'Chemin, programme, utilisateur, PID', signal);
  return off ? l.then(b => h('div', {}, off, b)) : l;
}
async function tabBody(tab, host, from, to, signal) {
  if (tab === 'conns') return connsList(host, from, to, signal);
  if (tab === 'files') return filesList(host, from, to, signal);
  if (tab !== 'listen') return procsList(host, from, to, signal);
  const l = await api('listeners', { host, from, to }, signal);
  if (!l.length) return h('div', { class: 'empty' }, 'Aucun port en écoute relevé sur cette période.');
  return h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, ['Service', 'Adresse', 'Programme', 'Vu de', 'à'].map(x => h('th', {}, x))),
    l.map(p => h('tr', p.proc ? opener(host, p.proc) : {}, h('td', {}, portName(p)), h('td', { class: 'mono' }, ['0.0.0.0', '::'].includes(p.addr) ? 'toutes' : p.addr), h('td', {}, p.comm || h('span', { class: 'muted' }, 'inconnu'), p.pid > 0 && h('span', { class: 'muted' }, ' ' + p.pid)), h('td', { class: 'nw' }, when(p.first)), h('td', { class: 'nw' }, when(p.last))))));
}

// ---- recherche sur toutes les machines ----
async function searchView(from, to, signal) {
  const tab = st.tab || '';
  return h('div', { class: 'page' }, h('div', { class: 'head' }, h('h1', {}, 'Recherche'), h('span', { class: 'muted' }, 'sur toutes les machines')),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, [['', 'Processus et commandes'], ['conns', 'Connexions'], ['files', 'Fichiers']].map(([k, n]) => h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ kind: '', peer: '', peerIP: '', tab: k }) }, n))),
      await ({ conns: connsList, files: filesList }[tab] || procsList)(0, from, to, signal)));
}

// ---- détail d'un processus ----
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
      h('dl', {}, [['Exécutable', p.exe], ['Utilisateur', p.user + (p.login && p.login !== p.user ? ', session ouverte par ' + p.login : '')], ['Service', p.unit], ['Début', stamp(p.start)], ['Fin', p.end ? stamp(p.end) : '—'], ['Durée', p.end ? dur(p.end - p.start) : dur(Math.max(0, Date.now() + skewNow - p.start))], ['Résultat', result(p)], !p.exec && ['Origine', 'copie (fork) de son parent, sans programme propre']]
        .filter(x => x && x[1]).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'act' }, h('button', { onclick: () => go({ view: 'machine', id: host, ...clean, from: p.start - 60000, to: Math.max(p.start + 60000, Math.min(p.end || p.start + 6e5, p.start + 36e5) + 60000) }) }, 'Voir la machine à ce moment'),
        ai && p.exec && [' ', h('button', { onclick: () => newDraft({ host, proc: p.id, conn: 0 }, [p.cmd || p.comm]) }, 'Générer une règle Sigma')]),
      d.ancestors.length > 0 && [h('h3', {}, 'Lancé par'), d.ancestors.map(one)],
      d.children.length > 0 && [h('h3', {}, 'A lancé' + (d.children.length === 200 ? ' (200 derniers)' : '')), d.children.map(one)],
      d.conns.length > 0 && [h('h3', {}, 'Connexions' + (d.conns.length === 200 ? ' (200 dernières)' : '')), h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, [ai && 'Règle Sigma', ...connCols(false)].filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), d.conns.map(c => {
        const tr = connRow(false)({ ...c, proc: 0 });
        if (ai) tr.prepend(h('td', {}, h('button', { 'aria-label': 'Générer une règle Sigma pour cette connexion', onclick: () => newDraft({ host, proc: p.id, conn: c.id },
          [(c.in ? 'Connexion reçue de ' : 'Connexion émise vers ') + ap(c.raddr, c.rport) + (c.in ? ' sur le port ' + c.lport : '') + ' (' + c.proto + '), par ' + (c.comm || 'un programme inconnu'), p.cmd || p.comm]) }, 'Générer')));
        return tr;
      })))],
      d.files.length > 0 && [h('h3', {}, 'Fichiers' + (d.files.length === 200 ? ' (200 derniers accès)' : '')), h('div', { class: 'scroll' }, h('table', {}, h('tr', {}, fileCols().filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), d.files.map(fileRow())))]];
  } catch (e) {
    if (e.name === 'AbortError') return;
    body = [h('p', { class: 'muted' }, 'Ce processus n’est pas dans les données : ' + e.message)];
  }
  showDrawer(st.proc, 'Détail du processus', close, body);
}
function showDrawer(id, label, close, body) {
  const old = $('.drawer'), top = old?.dataset.id === id ? old.scrollTop : 0;
  const el = h('aside', { class: 'drawer', 'data-id': id, 'aria-label': label }, h('button', { class: 'close', onclick: close }, 'Fermer'), body);
  old ? old.replaceWith(el) : $('#app').append(el);
  el.scrollTop = top;
}

// ---- rédaction d'une règle par l'IA ----
// Le brouillon vit ici, pas dans l'adresse : fermer le panneau ne le perd pas.
let dr = null;
const draftId = o => o.host + '/' + o.proc + '/' + o.conn;
async function newDraft(origin, lines) {
  const same = dr && draftId(dr.origin) === draftId(origin);
  if (!same) {
    if (dr?.state === 'ready' && dr.edited && !confirm('Abandonner le brouillon en cours, « ' + draftTitle(dr.text) + ' » ?')) return;
    dr = { origin, lines, state: 'idle' };
  }
  go({ gen: origin.conn || 'p' });
  if (dr.state === 'idle' || dr.state === 'error') startDraft(dr);
}
const draftTitle = t => (/^title: *(.*)$/m.exec(t)?.[1] || 'sans titre').replace(/^(['"])(.*)\1$/, '$2');
async function startDraft(d) {
  Object.assign(d, { state: 'running', since: Date.now(), error: '', check: null, edited: false, id: '' });
  paintDraft();
  try {
    const { id } = await send('sigma/draft', d.origin);
    if (d !== dr || d.state !== 'running') return send('sigma/draft/cancel', { id });
    d.id = id;
    for (let missed = 0; d === dr && d.state === 'running' && d.id === id;) {
      await new Promise(ok => setTimeout(ok, 1000));
      let x;
      // Une coupure passagère du réseau n'arrête pas la rédaction.
      try { x = await api('sigma/draft', { id }); missed = 0; } catch (e) { if (e.name === 'AbortError' || ++missed > 10) throw e; continue; }
      if (d.state !== 'running' || d.id !== id || !x.done) continue;
      if (x.error) throw new Error(x.error);
      d.state = 'ready'; d.text = x.source;
      paintDraft();
      checkDraft(d);
    }
  } catch (e) {
    d.state = 'error'; d.error = e.name === 'AbortError' ? 'Session expirée.' : e.message;
    paintDraft();
  }
}
function stopDraft(d) {
  if (d.id) send('sigma/draft/cancel', { id: d.id }).catch(() => { });
  d.state = 'idle';
  go({ gen: '' });
}
// check contrôle d.text ; paint affiche d.check, d'abord vide, puis rempli.
async function check(d, origin, paint) {
  d.ctl?.abort();
  const { signal } = d.ctl = new AbortController(), [from, to] = win().map(Math.round);
  d.check = null;
  paint();
  try {
    const c = await answer(await fetch('/api/sigma/check', { method: 'POST', signal, body: JSON.stringify({ ...origin, source: d.text, from, to }) }));
    if (signal.aborted) return;
    d.check = { ...c, from, to };
  } catch (e) { if (e.name === 'AbortError') return; d.check = { failed: e.message }; }
  paint();
}
const checkDraft = d => check(d, d.origin, paintCheck);
const editor = (d, paint, recheck) => {
  const area = h('textarea', { class: 'mono', spellcheck: 'false', 'aria-label': 'Règle, au format YAML', rows: Math.min(Math.max(d.text.split('\n').length + 1, 14), 34), value: d.text, oninput: () => {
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
function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/yaml' })), download: (name.normalize('NFD').replace(/[^\w]+/g, '_').replace(/^_+|_+$/g, '').toLowerCase().slice(0, 80) || 'regle') + '.yml' });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
function draftDrawer() {
  const id = 'gen' + st.ph + '/' + st.proc + '/' + st.gen;
  if ($('.drawer')?.dataset.id !== id) { showDrawer(id, 'Nouvelle règle Sigma', () => go({ gen: '' }), h('div', { id: 'draft', class: 'edit' })); paintDraft(); }
}
const draftShown = () => dr && $('#draft') && +st.ph === dr.origin.host && +st.proc === dr.origin.proc && st.gen === String(dr.origin.conn || 'p');
function paintDraft() {
  const box = $('#draft'), d = dr;
  if (!box) return;
  const title = h('h2', {}, 'Nouvelle règle Sigma');
  // Adresse rouverte après un rechargement : rien ne part sans un clic.
  if (!draftShown() || d.state === 'idle') return box.replaceChildren(title, h('p', { class: 'muted' }, 'Pas de brouillon en cours pour cette ligne.'), h('button', { onclick: () => go({ gen: '' }) }, 'Revenir au détail'));
  const from = [h('h3', {}, 'Ligne de départ, sur ' + hostName(d.origin.host)), h('pre', { class: 'mono' }, d.lines.join('\n'))];
  if (d.state === 'running') {
    const age = h('span', { class: 'muted' }), tick = () => { age.textContent = dur(Math.floor((Date.now() - d.since) / 1000) * 1000 || 0).replace(/^0 ms$/, '0 s').replace(/,\d/, ''); if (age.isConnected && d.state === 'running') setTimeout(tick, 1000); };
    box.replaceChildren(title, ...from, h('p', { role: 'status' }, ai + ' rédige la règle… ', age), h('p', { class: 'muted' }, 'Cela peut prendre plusieurs minutes sans carte graphique. Vous pouvez fermer ce panneau et revenir par le même bouton.'),
      h('button', { onclick: () => stopDraft(d) }, 'Annuler'));
    return tick();
  }
  if (d.state === 'error') return box.replaceChildren(title, ...from, h('div', { class: 'warn', role: 'alert' }, 'La règle n’a pas pu être rédigée : ' + d.error + (/[.!?]$/.test(d.error) ? '' : '.')), h('button', { class: 'primary', onclick: () => startDraft(d) }, 'Réessayer'));
  const area = editor(d, paintCheck, () => d === dr && checkDraft(d));
  box.replaceChildren(title, h('p', { class: 'muted' }, 'Brouillon rédigé par ' + ai + ', à relire et à corriger. Rien n’est enregistré pour l’instant.'), ...from, h('h3', {}, 'Règle'), area, h('div', { id: 'check', role: 'status' }));
  paintCheck();
}
const warn = t => h('div', { class: 'warn' }, t);
// Ce que le serveur pense d'une règle ; line : elle part d'une ligne, qu'elle doit détecter.
function checkResult(c, host, line) {
  if (!c) return { out: [h('p', { class: 'muted' }, 'Contrôle en cours…')] };
  if (c.failed) return { out: [warn('Le contrôle a échoué : ' + c.failed)] };
  if (c.error) return { out: [warn('Règle invalide : ' + c.error)] };
  if (c.support === 'none') return { valid: true, out: [warn('Règle valide, mais non applicable ici : ' + c.reason + '.')] };
  const l = c.procs || c.conns || c.files || [], conn = !!c.conns, period = 'sur ' + hostName(host) + ', du ' + stamp(c.from) + ' au ' + stamp(c.to);
  const found = c.others < 0 ? 'Trop de données pour compter ses ' + (line ? 'autres ' : '') + 'résultats : choisissez une période plus courte.'
    : c.others ? ['Elle détecte ' + (line ? 'aussi ' : ''), h('b', {}, line ? plural(c.others, 'autre événement', 'autres événements') : plural(c.others, 'événement')), ' ' + period + (c.others > l.length ? ', dont :' : ' :')]
      : 'Aucun ' + (line ? 'autre ' : '') + 'événement détecté ' + period + '.';
  return { valid: true, out: [!line ? h('p', {}, '✓ Règle valide.') : c.match ? h('p', {}, '✓ Règle valide, qui détecte la ligne de départ.') : warn('Règle valide, mais elle ne détecte pas la ligne de départ.'),
    c.missing?.length > 0 && warn('Champs non collectés : ' + c.missing.join(', ') + '. La règle peut manquer des cas.'),
    host > 0 && h('p', {}, found),
    l.length > 0 && h('ul', { class: 'mono' }, l.map(x => h('li', {}, c.files ? OPS[x.op][0].toLowerCase() + ' ' + x.path + ' ' + x.comm : conn ? (x.in ? '← ' : '→ ') + ap(x.raddr, x.rport) + ' ' + x.comm : cutText(x.cmd || x.comm, 200))))].filter(Boolean) };
}
function paintCheck() {
  const box = $('#check'), d = dr;
  if (!box || !draftShown() || d.state !== 'ready') return;
  const c = d.check, { out, valid } = checkResult(c, d.origin.host, true), sure = valid && c.match && c.support !== 'none';
  box.replaceChildren(...out, ...(d.saveError ? [warn('Pas enregistrée : ' + d.saveError)] : []),
    h('div', { class: 'act' }, h('button', { class: sure && 'primary', disabled: !valid || d.saving, onclick: () => saveDraft(d) }, valid && !sure ? 'Enregistrer quand même' : 'Enregistrer la règle'), ' ',
      h('button', { onclick: () => download(draftTitle(d.text), d.text) }, 'Télécharger (.yml)'), ' ',
      h('button', { disabled: d.saving, onclick: () => (!d.edited || confirm('Remplacer le brouillon et vos corrections ?')) && startDraft(d) }, 'Générer à nouveau')));
}
const cutText = (t, n) => t.length > n ? t.slice(0, n) + '…' : t;

// ---- règles Sigma ----
const LEVELS = [['informational', 'Info'], ['low', 'Faible'], ['medium', 'Moyenne'], ['high', 'Élevée'], ['critical', 'Critique']];
const levelRank = r => LEVELS.findIndex(l => l[0] === r.level);
const badge = r => h('span', { class: 'level l-' + (LEVELS[levelRank(r)]?.[0] || 'none') }, LEVELS[levelRank(r)]?.[1] || 'Non précisée');
// Ce qui ne tient pas dans l'adresse : le dernier résultat, l'import, l'exécution en cours.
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
    if (st.view === 'sigma') go({ tab: 'resultats', rule: '', sh: host }, true);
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
  const shown = shownRules(), runnable = shown.filter(usable), tab = st.tab === 'resultats' ? 'resultats' : '';
  const seen = hosts.filter(x => x.lastSeen);
  const file = h('input', { type: 'file', multiple: true, accept: '.yml,.yaml,.zip', hidden: true, onchange: () => file.files.length && importRules(file.files) });
  const pick = h('button', { disabled: !!sg.busy, class: !sg.rules.length && 'primary', onclick: () => file.click() }, sg.busy === 'import' ? 'Import en cours…' : 'Importer des règles');
  return h('div', { class: 'page' },
    h('div', { class: 'head' }, h('h1', {}, 'Règles Sigma'), h('span', { class: 'muted' }, sg.rules.length ? plural(sg.rules.length, 'règle') + ', dont ' + plural(sg.rules.filter(usable).length, 'applicable') : 'aucune règle pour l’instant')),
    sg.error && h('div', { class: 'warn', role: 'alert' }, sg.error),
    sg.report && importReport(sg.report),
    h('section', { class: 'panel run' },
      h('label', {}, 'Machine ', h('select', { id: 'sigma-host', onchange: e => go({ sh: e.target.value }, true) }, seen.map(x => h('option', { value: x.id, selected: x.id === +st.sh }, x.label)))),
      h('span', { class: 'muted' }, 'du ' + stamp(from) + ' au ' + stamp(to) + ' (période choisie en haut)'),
      h('button', { class: sg.rules.length > 0 && 'primary', disabled: !!sg.busy || !runnable.length || !seen.length, onclick: () => runRules(runnable) }, sg.busy === 'run' ? 'Exécution en cours…' : 'Exécuter ' + plural(runnable.length, 'règle')),
      pick, file),
    h('section', { class: 'panel' }, h('div', { class: 'tabs', role: 'tablist' }, [['', 'Règles'], ['resultats', 'Résultats' + (sg.run ? ' (' + num(sg.run.hits.length) + ')' : '')]].map(([k, n]) =>
      h('button', { role: 'tab', 'aria-selected': String(k === tab), class: k === tab && 'on', onclick: () => go({ tab: k }) }, n))),
      tab ? runResult() : ruleList(shown, runnable)));
}
function importReport(r) {
  const parts = [r.added && plural(r.added, 'ajoutée'), r.updated && plural(r.updated, 'mise à jour', 'mises à jour'), r.unchanged && plural(r.unchanged, 'déjà présente'), r.kept && plural(r.kept, 'conservée'), r.failed && plural(r.failed, 'refusée')].filter(Boolean);
  return h('div', { class: 'warn', role: 'status' }, h('div', {}, 'Import terminé : ' + (parts.join(', ') || 'aucune règle pour Linux') + '.'),
    r.kept > 0 && h('div', {}, plural(r.kept, 'règle modifiée ici n’a pas été remplacée', 'règles modifiées ici n’ont pas été remplacées') + ' : pour reprendre la version du fichier, supprimez la règle puis importez-la à nouveau.'),
    r.unusable > 0 && h('div', {}, plural(r.unusable, 'règle importée ne peut', 'règles importées ne peuvent') + ' pas s’appliquer aux données collectées ; la colonne État dit pourquoi.'),
    r.other > 0 && h('div', {}, plural(r.other, 'règle laissée', 'règles laissées') + ' de côté : écrites pour un autre système que Linux.'),
    r.errors.length > 0 && h('details', {}, h('summary', {}, r.errors.length < r.failed ? 'Les ' + r.errors.length + ' premiers refus' : 'Refus'), r.errors.map(e => h('div', {}, h('span', { class: 'mono' }, e.file), ' : ' + e.error))));
}
const support = r => r.support === 'full' ? 'Applicable' : r.support === 'none' ? h('span', { class: 'muted' }, 'Non applicable : ' + r.reason)
  : ['En partie', h('div', { class: 'muted' }, 'sans ' + r.missing.join(', ') + ', peut manquer des cas')];
function ruleList(shown, runnable) {
  if (!sg.rules.length) return h('div', { class: 'empty' }, 'Importez des fichiers .yml, ou une archive .zip qui en contient. Le projet SigmaHQ en publie des milliers ; seules celles pour Linux seront gardées. ',
    h('a', { href: 'https://github.com/SigmaHQ/sigma/releases/latest', target: '_blank', rel: 'noopener noreferrer' }, 'Voir les archives de SigmaHQ'));
  const hint = 'Titre, description, technique ATT&CK';
  const open = r => ({ class: 'click', tabindex: 0, onclick: () => getSelection().isCollapsed && go({ rule: r.id }), onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) go({ rule: r.id }); } });
  return h('div', {}, h('div', { class: 'filters' },
    h('input', { type: 'search', 'data-keep': 'q', placeholder: hint, 'aria-label': hint, value: st.q || '', oninput: e => { clearTimeout(typing); const v = e.target.value; typing = setTimeout(() => go({ q: v }, true), 300); } }),
    h('select', { 'aria-label': 'Gravité', 'data-keep': 'level', onchange: e => go({ level: e.target.value }) }, [['', 'Toutes les gravités'], ['low', 'Faible et plus'], ['medium', 'Moyenne et plus'], ['high', 'Élevée et plus'], ['critical', 'Critique']].map(([k, n]) => h('option', { value: k, selected: k === (st.level || '') }, n))),
    (st.kind === 'made' || sg.rules.some(r => r.made || r.edited)) && h('select', { 'aria-label': 'Origine', 'data-keep': 'made', onchange: e => go({ kind: e.target.value }) }, [['', 'Toutes origines'], ['made', 'Créées ou modifiées ici']].map(([k, n]) => h('option', { value: k, selected: k === (st.kind || '') }, n))),
    h('span', { class: 'muted' }, plural(shown.length, 'règle') + ', ' + plural(runnable.length, 'applicable')),
    h('button', { class: 'end', disabled: !!sg.busy || !shown.length, onclick: () => confirm('Supprimer ' + plural(shown.length, 'règle') + ' du serveur ?') && deleteRules(shown) }, 'Supprimer ces règles')),
    shown.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Gravité', 'Règle', 'Source', 'État', ''].map(c => h('th', {}, c)))),
      h('tbody', {}, shown.map(r => h('tr', open(r), h('td', {}, badge(r)), h('td', { class: 'rule' }, r.title, r.made && [' ', h('span', { class: 'level', title: 'Créée ici avec ' + r.made }, 'Créée ici')], r.edited && [' ', h('span', { class: 'level' }, 'Modifiée')], h('div', { class: 'muted' }, r.description)), h('td', { class: 'nw' }, r.source), h('td', { class: 'state' }, support(r)),
        h('td', {}, usable(r) && h('button', { disabled: !!sg.busy, 'aria-label': 'Exécuter ' + r.title, onclick: e => { e.stopPropagation(); runRules([r]); } }, 'Exécuter'))))))) : h('div', { class: 'empty' }, 'Aucune règle ne correspond à ce filtre.'));
}
function runResult() {
  const x = sg.run;
  if (!x) return h('div', { class: 'empty' }, 'Aucune exécution pour l’instant. Choisissez une machine et une période, puis exécutez les règles.');
  const hits = x.hits.map(t => ({ ...t, r: sg.rules.find(r => r.id === t.rule) })).filter(t => t.r).sort((a, b) => levelRank(b.r) - levelRank(a.r) || b.total - a.total);
  const seen = [x.procs > 0 && plural(x.procs, 'programme lancé', 'programmes lancés'), x.conns > 0 && plural(x.conns, 'connexion'), x.files > 0 && plural(x.files, 'accès', 'accès') + ' à des fichiers'].filter(Boolean).join(', ');
  return h('div', {}, h('p', {}, h('b', {}, hits.length ? plural(hits.length, 'règle a trouvé quelque chose', 'règles ont trouvé quelque chose') : 'Aucune règle n’a rien trouvé'), ' sur ' + hostName(x.host) + ', du ' + stamp(x.from) + ' au ' + stamp(x.to) + '. ',
    h('span', { class: 'muted' }, plural(x.rules, 'règle exécutée', 'règles exécutées') + (seen ? ' sur ' + seen : ', mais aucune donnée collectée à examiner sur cette période') + '.')),
    hits.map(t => h('details', { class: 'hit-rule', open: sg.open.has(t.rule), ontoggle: e => sg.open[e.target.open ? 'add' : 'delete'](t.rule) },
      h('summary', {}, badge(t.r), h('span', { class: 'grow' }, t.r.title), h('span', { class: 'num' }, plural(t.total, 'événement'))),
      h('p', {}, t.r.description, ' ', h('button', { onclick: () => go({ rule: t.rule }) }, 'Voir la règle')),
      t.r.falsePositives?.length > 0 && h('p', { class: 'muted' }, 'Fausses alertes possibles : ' + t.r.falsePositives.join(' ; ')),
      t.total > (t.procs || t.conns || t.files).length && h('p', { class: 'muted' }, 'Les ' + (t.procs || t.conns || t.files).length + ' plus récents :'),
      h('div', { class: 'scroll' }, t.procs ? h('table', {}, h('tr', {}, ['Début', 'PID', 'Utilisateur', 'Commande', 'Résultat'].map(c => h('th', { class: c === 'PID' && 'num' }, c))),
        t.procs.map(p => h('tr', opener(p.host, p.id), h('td', { class: 'nw' }, stamp(p.start)), h('td', { class: 'num' }, p.pid), h('td', { class: 'nw' }, p.user, p.login && p.login !== p.user && h('span', { class: 'muted' }, ' (' + p.login + ')')), h('td', { class: 'cmd mono' }, h('span', { title: p.cmd }, p.cmd)), h('td', { class: 'nw' }, result(p)))))
        : t.files ? h('table', {}, h('tr', {}, fileCols(false, true).filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), t.files.map(fileRow(false, true)))
        : h('table', {}, h('tr', {}, connCols(false).filter(Boolean).map(c => h('th', { class: c[0] === '#' && 'num' }, c.replace('#', '')))), t.conns.map(connRow(false)))))));
}
// ---- modification d'une règle du serveur ----
// Comme un brouillon, le texte en cours survit à la fermeture du panneau.
let ed = null;
function editRule(r, source) {
  if (ed?.edited && ed.id !== r.id && !confirm('Abandonner les modifications de « ' + ed.title + ' » ?')) return;
  ed = { id: r.id, title: r.title, imported: !r.made, text: source };
  editDrawer();
}
function editDrawer() {
  const d = ed, id = 'edit' + d.id, host = +$('#sigma-host')?.value || 0, when = [st.from, st.to, st.r].join();
  if ($('.drawer')?.dataset.id !== id) {
    showDrawer(id, 'Modifier la règle', () => go({ rule: '' }), h('div', { class: 'edit' }, h('h2', {}, 'Modifier la règle'),
      d.imported && h('p', { class: 'muted' }, 'Règle importée : une fois modifiée ici, un nouvel import ne la remplacera plus.'),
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
  box.replaceChildren(...out, ...(d.saveError ? [warn('Pas enregistrée : ' + d.saveError)] : []),
    h('div', { class: 'act' }, h('button', { class: 'primary', disabled: !valid || !d.edited || d.saving, onclick: () => saveEdit(d) }, 'Enregistrer les modifications'), ' ',
      h('button', { disabled: d.saving, onclick: () => (!d.edited || confirm('Abandonner vos modifications ?')) && stopEdit() }, 'Annuler')));
}
async function ruleDrawer(signal) {
  const close = () => go({ rule: '' }), r = sg.rules.find(x => x.id === +st.rule);
  if (r && ed?.id === r.id) return editDrawer();
  let body = [h('p', { class: 'muted' }, 'Cette règle n’est plus sur le serveur.')];
  if (r) {
    const { source } = await api('sigma/source', { id: r.id }, signal);
    const list = (n, l, f = x => x) => l?.length > 0 && [n, l.map(x => h('div', {}, f(x)))];
    const url = x => /^https?:\/\//.test(x) ? h('a', { href: x, target: '_blank', rel: 'noopener noreferrer' }, x) : x;
    body = [h('h2', {}, r.title), h('p', {}, badge(r)), h('p', {}, r.description),
      h('dl', {}, [['État', support(r)], ['Source', r.source], ['Auteur', r.author], ['Licence', r.license], ['Maturité', r.status], list('Étiquettes', r.tags), list('Fausses alertes', r.falsePositives), list('Références', r.references, url), r.made ? ['Créée ici', 'le ' + stamp(r.imported) + ', avec ' + r.made] : ['Importée', stamp(r.imported)], r.edited && ['Modifiée ici', 'le ' + stamp(+r.edited)]]
        .filter(x => x && x[1]).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'act' }, usable(r) && h('button', { class: 'primary', disabled: !!sg.busy, onclick: () => runRules([r]) }, 'Exécuter cette règle'), ' ', h('button', { onclick: () => editRule(r, source) }, 'Modifier'), ' ', h('button', { onclick: () => download(r.title, source) }, 'Télécharger (.yml)'), ' ', h('button', { disabled: !!sg.busy, onclick: () => deleteRules([r]) }, 'Supprimer')),
      h('pre', { class: 'mono' }, source)];
  }
  showDrawer(st.rule, 'Détail de la règle', close, body);
}
addEventListener('keydown', e => { if (e.key === 'Escape' && authorOpen) { closeAuthor(); $('.author summary')?.focus(); } else if (e.key === 'Escape' && (st.proc || st.rule)) go(st.gen ? { gen: '' } : st.proc ? { proc: '', ph: '' } : { rule: '' }); });
addEventListener('hashchange', () => render());
render();
