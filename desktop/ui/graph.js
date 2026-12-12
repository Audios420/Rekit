// rekit graph view: a layered layout (Sugiyama style) and a pan/zoom viewer.
// No libraries. Used for basic-block flow graphs and call graphs (app.js).
//
//   layout(nodes, edges, opts) -> { nodes: Map(id -> {x, y, w, h}), edges: [{...edge, points, back}], width, height }
//   mount(el, { nodes, edges, html, root, onNode }) -> { fit, zoomBy, reset, center, destroy }
//
// Layout steps: break cycles (back edges found by depth-first search from the
// root), rank by longest path, add dummy nodes so long edges route between
// boxes, order each layer by barycenters (fewest crossings kept), then place
// boxes as close to their neighbours as the gaps allow (isotonic regression).
'use strict';

(function () {
  const GAP_X = 36;      // between boxes in a layer
  const GAP_Y = 56;      // between layers
  const DUMMY_W = 14;    // room kept for an edge passing through a layer
  const MARGIN = 40;

  function layout(nodeList, edgeList, opts = {}) {
    const ids = nodeList.map((n) => n.id);
    const N = new Map(nodeList.map((n, i) => [n.id, { ...n, i, order: n.order ?? i }]));
    const edges = edgeList.filter((e) => N.has(e.from) && N.has(e.to));
    const out = new Map(ids.map((id) => [id, []]));
    const inn = new Map(ids.map((id) => [id, []]));
    edges.forEach((e, k) => { out.get(e.from).push(k); inn.get(e.to).push(k); });

    // 1. Back edges: depth-first from the root, then from anything not reached.
    const state = new Map();
    const back = new Set();
    const seeds = [];
    if (opts.root != null && N.has(opts.root)) seeds.push(opts.root);
    ids.filter((id) => !inn.get(id).length).sort((a, b) => N.get(a).order - N.get(b).order).forEach((id) => seeds.push(id));
    ids.slice().sort((a, b) => N.get(a).order - N.get(b).order).forEach((id) => seeds.push(id));
    for (const s of seeds) {
      if (state.has(s)) continue;
      const stack = [[s, 0]];
      state.set(s, 1);
      while (stack.length) {
        const top = stack[stack.length - 1];
        const ks = out.get(top[0]);
        if (top[1] >= ks.length) { state.set(top[0], 2); stack.pop(); continue; }
        const k = ks[top[1]++];
        const v = edges[k].to;
        if (v === top[0]) continue; // self loop: drawn on the side
        const st = state.get(v);
        if (st === 1) back.add(k);
        else if (!st) { state.set(v, 1); stack.push([v, 0]); }
      }
    }

    // 2. Ranks: longest path over the acyclic edges (back edges reversed).
    const dag = [];
    edges.forEach((e, k) => {
      if (e.from === e.to) return;
      dag.push(back.has(k) ? { u: e.to, v: e.from, k } : { u: e.from, v: e.to, k });
    });
    const succ = new Map(ids.map((id) => [id, []]));
    const indeg = new Map(ids.map((id) => [id, 0]));
    dag.forEach((d) => { succ.get(d.u).push(d); indeg.set(d.v, indeg.get(d.v) + 1); });
    const rank = new Map(ids.map((id) => [id, 0]));
    const flat = new Set();
    const queue = ids.filter((id) => !indeg.get(id));
    for (let q = 0; q < queue.length; q++) {
      const u = queue[q];
      for (const d of succ.get(u)) {
        rank.set(d.v, Math.max(rank.get(d.v), rank.get(u) + 1));
        indeg.set(d.v, indeg.get(d.v) - 1);
        if (!indeg.get(d.v)) queue.push(d.v);
      }
    }
    // Fixed ranks, when given (the call graph: one layer per call depth).
    if (nodeList.every((n) => Number.isFinite(n.rank))) {
      ids.forEach((id) => rank.set(id, N.get(id).rank));
      const lo = Math.min(...ids.map((id) => rank.get(id)));
      ids.forEach((id) => rank.set(id, rank.get(id) - lo));
      // Direction comes from the ranks: upward edges are back edges, flat ones aren't drawn.
      back.clear();
      dag.length = 0;
      edges.forEach((e, k) => {
        if (e.from === e.to) return;
        const ru = rank.get(e.from), rv = rank.get(e.to);
        if (ru < rv) dag.push({ u: e.from, v: e.to, k });
        else if (ru > rv) { dag.push({ u: e.to, v: e.from, k }); back.add(k); }
        else flat.add(k);
      });
      succ.forEach((l) => { l.length = 0; });
      dag.forEach((d) => succ.get(d.u).push(d));
    } else
    // Pull sources down next to what they feed (keeps a caller just above its callee).
    for (const id of ids) {
      if (dag.some((d) => d.v === id)) continue;
      const below = succ.get(id).map((d) => rank.get(d.v));
      if (below.length) rank.set(id, Math.max(rank.get(id), Math.min(...below) - 1));
    }

    // 3. Layers, with dummy nodes on long edges.
    const V = new Map(); // layout vertices: real and dummy
    ids.forEach((id) => V.set(id, { id, real: true, w: N.get(id).w, h: N.get(id).h, r: rank.get(id), up: [], down: [], order: N.get(id).order }));
    const chains = new Map(); // edge index -> vertex ids from u to v (dag direction)
    let dn = 0;
    for (const d of dag) {
      const chain = [d.u];
      for (let r = rank.get(d.u) + 1; r < rank.get(d.v); r++) {
        const id = `\u0000d${dn++}`;
        V.set(id, { id, real: false, w: DUMMY_W, h: 0, r, up: [], down: [], order: N.get(d.u).order });
        chain.push(id);
      }
      chain.push(d.v);
      for (let j = 0; j + 1 < chain.length; j++) {
        V.get(chain[j]).down.push(chain[j + 1]);
        V.get(chain[j + 1]).up.push(chain[j]);
      }
      chains.set(d.k, chain);
    }
    const nLayers = Math.max(0, ...[...V.values()].map((v) => v.r)) + 1;
    let layers = Array.from({ length: nLayers }, () => []);
    // Initial order: depth-first discovery, so a branch's blocks sit together.
    const seen = new Set();
    const visit = (id) => {
      const stack = [id];
      while (stack.length) {
        const x = stack.pop();
        if (seen.has(x)) continue;
        seen.add(x);
        layers[V.get(x).r].push(x);
        const next = V.get(x).down.slice().sort((a, b) => V.get(b).order - V.get(a).order);
        next.forEach((n) => { if (!seen.has(n)) stack.push(n); });
      }
    };
    seeds.forEach((s) => { if (V.has(s)) visit(s); });
    [...V.keys()].forEach((id) => { if (!seen.has(id)) visit(id); });

    // 4. Crossing reduction: barycenter sweeps, keeping the best ordering found.
    const pos = new Map();
    const index = () => layers.forEach((L) => L.forEach((id, i) => pos.set(id, i)));
    index();
    const crossings = () => {
      let c = 0;
      for (let r = 0; r + 1 < layers.length; r++) {
        const segs = [];
        layers[r].forEach((id) => V.get(id).down.forEach((t) => segs.push([pos.get(id), pos.get(t)])));
        for (let a = 0; a < segs.length; a++) for (let b = a + 1; b < segs.length; b++) {
          if ((segs[a][0] - segs[b][0]) * (segs[a][1] - segs[b][1]) < 0) c++;
        }
        if (c > 1e7) return c;
      }
      return c;
    };
    let best = layers.map((L) => L.slice());
    let bestC = crossings();
    const bigGraph = V.size > 1500;
    for (let it = 0; it < (bigGraph ? 4 : 16) && bestC > 0; it++) {
      const downward = it % 2 === 0;
      const order = downward ? layers.map((_, r) => r) : layers.map((_, r) => layers.length - 1 - r);
      for (const r of order) {
        const L = layers[r];
        const bc = new Map(L.map((id) => {
          const nb = downward ? V.get(id).up : V.get(id).down;
          return [id, nb.length ? nb.reduce((s, x) => s + pos.get(x), 0) / nb.length : pos.get(id)];
        }));
        L.sort((a, b) => bc.get(a) - bc.get(b) || pos.get(a) - pos.get(b));
        L.forEach((id, i) => pos.set(id, i));
      }
      const c = bigGraph ? 0 : crossings();
      if (c < bestC) { bestC = c; best = layers.map((L) => L.slice()); }
    }
    layers = best;
    index();

    // 5. X positions: each box as near its neighbours as the gaps allow.
    const x = new Map();
    layers.forEach((L) => {
      let at = 0;
      L.forEach((id) => { const w = V.get(id).w; x.set(id, at + w / 2); at += w + GAP_X; });
      const shift = at / 2;
      L.forEach((id) => x.set(id, x.get(id) - shift));
    });
    const place = (L, want) => {
      // Isotonic regression (pool adjacent violators) on x - minimum offset.
      const off = [];
      let o = 0;
      L.forEach((id, i) => { if (i) o += (V.get(L[i - 1]).w + V.get(id).w) / 2 + GAP_X; off.push(o); });
      const blocks = [];
      L.forEach((id, i) => {
        blocks.push({ sum: want[i] - off[i], n: 1, from: i });
        while (blocks.length > 1) {
          const b = blocks[blocks.length - 1], a = blocks[blocks.length - 2];
          if (a.sum / a.n <= b.sum / b.n) break;
          a.sum += b.sum; a.n += b.n; blocks.pop();
        }
      });
      blocks.forEach((b) => { for (let i = b.from; i < b.from + b.n; i++) x.set(L[i], b.sum / b.n + off[i]); });
    };
    const want = (id, dir) => {
      const v = V.get(id);
      const nb = dir === 'up' ? v.up : dir === 'down' ? v.down : [...v.up, ...v.down];
      if (!nb.length) return x.get(id);
      // Dummies pull harder, which straightens long edges.
      let s = 0, w = 0;
      nb.forEach((n) => { const k = V.get(n).real ? 1 : 2; s += x.get(n) * k; w += k; });
      return s / w;
    };
    for (let it = 0; it < 12; it++) {
      const dir = it % 3 === 2 ? 'both' : it % 2 ? 'down' : 'up';
      const order = dir === 'down' ? layers.map((_, r) => layers.length - 1 - r) : layers.map((_, r) => r);
      for (const r of order) place(layers[r], layers[r].map((id) => want(id, dir)));
    }

    // 6. Y positions by layer.
    const top = [];
    let y = MARGIN;
    const layerH = layers.map((L) => Math.max(0, ...L.map((id) => V.get(id).h)));
    layers.forEach((_, r) => { top.push(y); y += layerH[r] + GAP_Y; });
    let minX = Infinity, maxX = -Infinity;
    for (const [id, v] of V) { minX = Math.min(minX, x.get(id) - v.w / 2); maxX = Math.max(maxX, x.get(id) + v.w / 2); }
    if (!isFinite(minX)) { minX = 0; maxX = 0; }
    const dx = MARGIN - minX;
    const placed = new Map();
    ids.forEach((id) => {
      const v = V.get(id);
      placed.set(id, { id, x: x.get(id) + dx - v.w / 2, y: top[v.r], w: v.w, h: v.h });
    });

    // 7. Edge routes, with ports spread along each box's top and bottom.
    const ports = new Map(); // `${id}:top|bottom` -> [{k, other x}]
    const addPort = (id, side, k, ox) => {
      const key = id + ':' + side;
      if (!ports.has(key)) ports.set(key, []);
      ports.get(key).push({ k, ox });
    };
    const firstHop = (k, fromEnd) => {
      const ch = chains.get(k);
      const id = fromEnd ? ch[ch.length - 2] : ch[1];
      return x.get(id) + dx;
    };
    edges.forEach((e, k) => {
      if (e.from === e.to || !chains.has(k)) return;
      const ch = chains.get(k);
      // A chain runs top to bottom: its first vertex leaves from the bottom.
      addPort(ch[0], 'bottom', k, firstHop(k, false));
      addPort(ch[ch.length - 1], 'top', k, firstHop(k, true));
    });
    const portX = new Map();
    for (const [key, list] of ports) {
      const [id, side] = [key.slice(0, key.lastIndexOf(':')), key.slice(key.lastIndexOf(':') + 1)];
      const p = placed.get(id);
      list.sort((a, b) => a.ox - b.ox);
      const span = Math.min(p.w - 16, list.length * 14);
      list.forEach((it, i) => {
        const px = p.x + p.w / 2 + (list.length > 1 ? (i / (list.length - 1) - 0.5) * span : 0);
        portX.set(`${it.k}:${side}`, px);
      });
    }
    const routed = edges.map((e, k) => {
      if (e.from === e.to) {
        const p = placed.get(e.from);
        return { ...e, self: true, back: true, points: [{ x: p.x + p.w, y: p.y + p.h - 14 }, { x: p.x + p.w, y: p.y + 14 }] };
      }
      const ch = chains.get(k);
      if (!ch) return null;
      const pts = [];
      ch.forEach((id, j) => {
        const v = V.get(id);
        if (j === 0) { const p = placed.get(id); pts.push({ x: portX.get(`${k}:bottom`), y: p.y + p.h }); }
        else if (j === ch.length - 1) { const p = placed.get(id); pts.push({ x: portX.get(`${k}:top`), y: p.y }); }
        else { const cx = x.get(id) + dx; pts.push({ x: cx, y: top[v.r] }, { x: cx, y: top[v.r] + layerH[v.r] }); }
      });
      const isBack = back.has(k);
      return { ...e, back: isBack, points: isBack ? pts.reverse() : pts };
    });
    return { nodes: placed, edges: routed.filter(Boolean), width: maxX - minX + 2 * MARGIN, height: y - GAP_Y + MARGIN, crossings: bestC };
  }

  // Smooth path through route points: vertical S-curves between layers.
  function pathOf(e) {
    const p = e.points;
    if (e.self) {
      const [a, b] = p;
      return `M${a.x},${a.y} C${a.x + 34},${a.y} ${b.x + 34},${b.y} ${b.x},${b.y}`;
    }
    let d = `M${p[0].x},${p[0].y}`;
    for (let i = 1; i < p.length; i++) {
      const a = p[i - 1], b = p[i];
      if (a.x === b.x) { d += ` L${b.x},${b.y}`; continue; }
      const my = (a.y + b.y) / 2;
      d += ` C${a.x},${my} ${b.x},${my} ${b.x},${b.y}`;
    }
    return d;
  }

  const KINDS = ['taken', 'fall', 'jump', 'case', 'call', 'import'];

  function mount(el, spec) {
    el.innerHTML = '';
    el.classList.add('gv');
    const stage = document.createElement('div');
    stage.className = 'gv-stage';
    stage.tabIndex = 0;
    stage.setAttribute('aria-label', spec.label || 'Graph. Drag to pan, Ctrl and the mouse wheel to zoom, 0 to fit.');
    const world = document.createElement('div');
    world.className = 'gv-world';
    stage.appendChild(world);
    el.appendChild(stage);

    // Measure the boxes as the browser draws them, then lay them out.
    const boxes = new Map();
    world.innerHTML = spec.nodes.map((n) => `<div class="gv-node ${n.cls || ''}" data-node="${n.domId}">${spec.html(n)}</div>`).join('');
    world.querySelectorAll('.gv-node').forEach((d, i) => boxes.set(spec.nodes[i].id, d));
    const sized = spec.nodes.map((n, i) => {
      const d = boxes.get(n.id);
      return { id: n.id, w: Math.ceil(d.offsetWidth) || 120, h: Math.ceil(d.offsetHeight) || 30, order: n.order ?? i, rank: n.rank };
    });
    const L = layout(sized, spec.edges, { root: spec.root });
    for (const [id, p] of L.nodes) {
      const d = boxes.get(id);
      d.style.left = p.x + 'px';
      d.style.top = p.y + 'px';
    }
    world.style.width = L.width + 'px';
    world.style.height = L.height + 'px';

    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('class', 'gv-edges');
    svg.setAttribute('width', L.width);
    svg.setAttribute('height', L.height);
    const defs = document.createElementNS(svgNS, 'defs');
    defs.innerHTML = [...KINDS, 'back', 'hot'].map((k) => `<marker id="gv-a-${k}" class="gv-m-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z"/></marker>`).join('');
    svg.appendChild(defs);
    const paths = L.edges.map((e) => {
      const p = document.createElementNS(svgNS, 'path');
      const kind = KINDS.includes(e.kind) ? e.kind : 'jump';
      p.setAttribute('d', pathOf(e));
      p.setAttribute('class', `gv-e gv-e-${kind}${e.back ? ' gv-back' : ''}`);
      p.setAttribute('marker-end', `url(#gv-a-${e.back ? 'back' : kind})`);
      p.dataset.from = e.from;
      p.dataset.to = e.to;
      if (e.title) { const t = document.createElementNS(svgNS, 'title'); t.textContent = e.title; p.appendChild(t); }
      svg.appendChild(p);
      return p;
    });
    world.insertBefore(svg, world.firstChild);

    // Pan and zoom.
    let s = 1, tx = 0, ty = 0;
    const apply = () => { world.style.transform = `translate(${tx}px, ${ty}px) scale(${s})`; el.dataset.zoom = Math.round(s * 100); spec.onZoom?.(s); };
    const clamp = (v) => Math.min(2, Math.max(0.1, v));
    const zoomAt = (ns, cx, cy) => { ns = clamp(ns); tx = cx - (cx - tx) * (ns / s); ty = cy - (cy - ty) * (ns / s); s = ns; apply(); };
    const fit = () => {
      const W = stage.clientWidth, H = stage.clientHeight;
      s = clamp(Math.min(1, W / L.width, H / L.height));
      tx = (W - L.width * s) / 2;
      ty = Math.max(0, (H - L.height * s) / 2);
      apply();
    };
    const center = (id) => {
      const p = L.nodes.get(id);
      if (!p) return;
      const W = stage.clientWidth;
      tx = W / 2 - (p.x + p.w / 2) * s;
      ty = 24 - p.y * s;
      apply();
    };
    const reset = (id) => {
      const W = stage.clientWidth, H = stage.clientHeight;
      const f = Math.min(W / L.width, H / L.height);
      if (f >= 0.6 || id == null) fit();
      else { s = 1; center(id); }
    };
    stage.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = stage.getBoundingClientRect();
      if (e.ctrlKey || e.metaKey) zoomAt(s * Math.exp(-e.deltaY * 0.0022), e.clientX - r.left, e.clientY - r.top);
      else { tx -= e.shiftKey ? e.deltaY : e.deltaX; ty -= e.shiftKey ? 0 : e.deltaY; apply(); }
    }, { passive: false });
    let drag = null, moved = false;
    stage.addEventListener('pointerdown', (e) => {
      if (e.button !== 0 && e.button !== 1) return;
      if (e.target.closest('.k-fn, a, button, input, select')) return;
      drag = { x: e.clientX, y: e.clientY, tx, ty, id: e.pointerId };
      moved = false;
    });
    stage.addEventListener('pointermove', (e) => {
      if (!drag) return;
      const ddx = e.clientX - drag.x, ddy = e.clientY - drag.y;
      if (!moved && Math.abs(ddx) + Math.abs(ddy) < 4) return;
      if (!moved) { moved = true; stage.setPointerCapture(drag.id); stage.classList.add('panning'); }
      tx = drag.tx + ddx; ty = drag.ty + ddy; apply();
    });
    const end = () => { drag = null; stage.classList.remove('panning'); };
    stage.addEventListener('pointerup', end);
    stage.addEventListener('pointercancel', end);
    // A drag is not a click.
    stage.addEventListener('click', (e) => { if (moved) { e.stopPropagation(); e.preventDefault(); moved = false; } }, true);
    stage.addEventListener('keydown', (e) => {
      const step = 60;
      if (e.key === '+' || e.key === '=') zoomAt(s * 1.2, stage.clientWidth / 2, stage.clientHeight / 2);
      else if (e.key === '-') zoomAt(s / 1.2, stage.clientWidth / 2, stage.clientHeight / 2);
      else if (e.key === '0') fit();
      else if (e.key === 'ArrowLeft') { tx += step; apply(); }
      else if (e.key === 'ArrowRight') { tx -= step; apply(); }
      else if (e.key === 'ArrowUp') { ty += step; apply(); }
      else if (e.key === 'ArrowDown') { ty -= step; apply(); }
      else return;
      e.preventDefault();
      e.stopPropagation();
    });

    // Selecting a box lights up its edges.
    const pick = (id) => {
      boxes.forEach((d, k) => d.classList.toggle('sel', k === id));
      paths.forEach((p) => {
        const hot = id != null && (p.dataset.from === id || p.dataset.to === id);
        p.classList.toggle('hot', hot);
        if (hot) p.parentNode.appendChild(p); // draw on top
      });
    };
    boxes.forEach((d, id) => {
      d.addEventListener('click', (e) => {
        if (e.target.closest('.k-fn, a, button')) return;
        pick(id);
        spec.onNode?.(id, e);
      });
    });

    requestAnimationFrame(() => { reset(spec.root); if (spec.root != null) pick(spec.root); });
    return {
      fit, reset: () => reset(spec.root), center: (id) => { center(id); pick(id); },
      zoomBy: (f) => zoomAt(s * f, stage.clientWidth / 2, stage.clientHeight / 2),
      zoom100: () => zoomAt(1, stage.clientWidth / 2, stage.clientHeight / 2),
      layout: L,
      destroy: () => { el.innerHTML = ''; el.classList.remove('gv'); },
    };
  }

  window.RekitGraph = { layout, mount };
})();
