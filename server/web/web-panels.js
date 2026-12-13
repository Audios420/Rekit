// rekit in a browser: the server's Runs and Files, and Automatic on the server.
// Loaded after app.js, so it can use the window's own helpers (act, openMany,
// startRecover, toast, logAppend, renderAuto, A, nativeArgs, toolArgs, and
// G / openAgent / agentLine / agentUsage / renderAgent for the AI runs).
'use strict';

(() => {
  const W = window.rekitWeb;
  const { call, h, download } = W;
  const fmtSize = (n) => (n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(1)} GB` : n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(1)} MB` : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${n} B`);
  const fmtTime = (s) => (s ? new Date(s * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');
  const fmtDur = (a, b) => { const s = Math.max(0, (b || Date.now() / 1000) - a) | 0; return s >= 3600 ? `${(s / 3600) | 0} h ${((s % 3600) / 60) | 0} min` : s >= 60 ? `${(s / 60) | 0} min ${s % 60} s` : `${s} s`; };
  const fileName = (p) => String(p || '').split('/').pop();
  const X = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';

  function dialog(id, title) {
    const d = document.createElement('div');
    d.id = id;
    d.className = 'overlay';
    d.hidden = true;
    d.innerHTML = `<div class="dialog web-panel" role="dialog" aria-modal="true" aria-labelledby="${id}-title"><div class="dialog-head"><h1 id="${id}-title">${title}</h1><span class="muted small" id="${id}-sub"></span><div class="grow"></div><button class="icon-btn" data-close aria-label="Close">${X}</button></div><div class="dialog-body column" id="${id}-body"></div></div>`;
    document.body.appendChild(d);
    d.querySelector('[data-close]').onclick = () => { d.hidden = true; };
    d.addEventListener('click', (e) => { if (e.target === d) d.hidden = true; });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !d.hidden) { d.hidden = true; e.stopPropagation(); } }, true);
    return d;
  }

  // ---------------------------------------------------------- Runs
  const runs = dialog('web-runs', 'Runs');
  let jobs = [];
  const openLogs = new Map(); // job id -> { next, el }
  let runsTimer = null;

  const STATE = { running: ['running', 'chip-blue'], done: ['done', 'ok'], failed: ['failed', 'bad'], cancelled: ['cancelled', 'warn'], interrupted: ['interrupted', 'warn'] };

  function renderRuns() {
    const body = document.getElementById('web-runs-body');
    const live = jobs.filter((j) => j.state === 'running').length;
    document.getElementById('web-runs-sub').textContent = jobs.length ? `${live} running · kept for 7 days` : '';
    if (!jobs.length) { body.innerHTML = '<p class="muted">Nothing has run yet. Decompiles, exports, Recover and Automatic show up here, and keep running on the server when you close the tab.</p>'; return; }
    // Keep open logs where they are while re-rendering.
    const keep = new Map([...openLogs].map(([id, o]) => [id, o.el]));
    body.innerHTML = jobs.map((j) => {
      const [st, cls] = STATE[j.state] || [j.state, ''];
      const files = j.kind === 'automatic' && j.files?.length
        ? `<div class="web-files">${j.files.map((f) => `<span class="small"><span class="mono">${h(fileName(f.path))}</span> <span class="muted">${h(f.status)}${f.detail ? ` · ${h(f.detail)}` : ''}</span></span>`).join('')}</div>` : '';
      const canImprove = j.kind === 'command' && j.state === 'done' && j.out && /^(Exporting|Recovering)/.test(j.label);
      const isRecover = j.kind === 'command' && /^Recovering/.test(j.label) && j.file;
      const actions = [
        `<button class="link" data-log="${j.id}">${openLogs.has(j.id) ? 'Hide log' : 'Log'}</button>`,
        j.kind === 'agent' ? `<button class="link" data-agent="${j.id}">${j.state === 'running' ? 'Show progress' : 'Show result'}</button>` : '',
        isRecover && (j.state === 'running' || j.state === 'done') ? `<button class="link" data-recover="${j.id}">${j.state === 'running' ? 'Show progress' : 'Show result'}</button>` : '',
        canImprove ? `<button class="link" data-improve="${h(j.out)}">Improve with Claude…</button>` : '',
        j.state === 'running' ? `<button class="link" data-cancel="${j.id}">Cancel</button>` : '',
        j.kind === 'automatic' && j.state === 'running' ? `<button class="link" data-show="${j.id}">Show in Automatic</button>` : '',
        j.file ? `<button class="link" data-openfile="${h(j.file)}">Open ${h(fileName(j.file))}</button>` : '',
        j.out && j.state !== 'running' ? `<button class="link" data-dl="${h(j.out)}">Download results (.zip)</button>` : '',
      ].join('');
      return `<div class="web-run"><div class="web-run-top"><span class="chip ${cls}">${j.state === 'running' ? '<span class="spinner tiny"></span> ' : ''}${h(st)}</span><b>${h(j.label)}</b><span class="grow"></span><span class="muted small">${h(fmtTime(j.started))} · ${h(fmtDur(j.started, j.ended))}</span></div>`
        + (j.usage ? `<div class="small"><span class="chip chip-blue">$${(j.usage.cost_usd || 0).toFixed(2)} of $${(j.usage.cap_usd || 0).toFixed(2)}</span></div>` : '')
        + (j.error ? `<div class="small bad">${h(j.error)}</div>` : j.last ? `<div class="small muted mono web-last">${h(j.last)}</div>` : '')
        + files + `<div class="web-actions">${actions}</div><div data-logbox="${j.id}"></div></div>`;
    }).join('');
    for (const [id, el] of keep) {
      const slot = body.querySelector(`[data-logbox="${id}"]`);
      if (slot) slot.replaceWith(el); else openLogs.delete(id);
    }
    body.querySelectorAll('[data-log]').forEach((b) => { b.onclick = () => toggleLog(+b.dataset.log); });
    body.querySelectorAll('[data-cancel]').forEach((b) => { b.onclick = async () => { b.disabled = true; await call('job_cancel', { id: +b.dataset.cancel }).catch(() => {}); refreshRuns(); }; });
    body.querySelectorAll('[data-dl]').forEach((b) => { b.onclick = () => download(b.dataset.dl); });
    body.querySelectorAll('[data-openfile]').forEach((b) => { b.onclick = () => { runs.hidden = true; openMany([b.dataset.openfile]); }; });
    body.querySelectorAll('[data-show]').forEach((b) => { b.onclick = () => { runs.hidden = true; showAuto(+b.dataset.show); }; });
    body.querySelectorAll('[data-agent]').forEach((b) => { b.onclick = () => { runs.hidden = true; showAgent(+b.dataset.agent); }; });
    body.querySelectorAll('[data-recover]').forEach((b) => { b.onclick = () => { runs.hidden = true; showRecover(+b.dataset.recover); }; });
    body.querySelectorAll('[data-improve]').forEach((b) => { b.onclick = () => { runs.hidden = true; openAgent(b.dataset.improve); }; });
  }

  async function toggleLog(id) {
    if (openLogs.has(id)) { openLogs.get(id).el.remove(); openLogs.delete(id); renderRuns(); return; }
    const el = document.createElement('pre');
    el.className = 'web-log mono small';
    el.dataset.logbox = id;
    openLogs.set(id, { next: 0, el });
    renderRuns();
    await pollLog(id);
  }

  async function pollLog(id) {
    const o = openLogs.get(id);
    if (!o) return;
    try {
      const r = await call('job_log', { id, from: o.next });
      const atEnd = o.el.scrollHeight - o.el.scrollTop - o.el.clientHeight < 24;
      if (r.from > o.next && o.next > 0) o.el.textContent += '…\n';
      if (r.lines.length) o.el.textContent += r.lines.join('\n') + '\n';
      if (!o.el.textContent) o.el.textContent = '(no output yet)\n';
      o.next = r.next;
      if (atEnd) o.el.scrollTop = o.el.scrollHeight;
      if (r.job.state === 'running' && !runs.hidden) setTimeout(() => pollLog(id), 1000);
    } catch (e) { o.el.textContent += `\n${e}\n`; }
  }

  async function refreshRuns() {
    clearTimeout(runsTimer);
    try { jobs = await call('jobs_list', {}); } catch { /* signed out or offline */ }
    badge();
    if (!runs.hidden) {
      renderRuns();
      runsTimer = setTimeout(refreshRuns, jobs.some((j) => j.state === 'running') ? 2000 : 10000);
    } else if (jobs.some((j) => j.state === 'running')) {
      runsTimer = setTimeout(refreshRuns, 5000);
    }
  }

  let runsBtn = null;
  function badge() {
    if (!runsBtn) return;
    const n = jobs.filter((j) => j.state === 'running').length;
    runsBtn.innerHTML = `Runs${n ? ` <span class="web-badge">${n}</span>` : ''}`;
  }

  // ---------------------------------------------------------- Automatic on the server
  let autoFollow = 0;
  async function followAuto(id) {
    const me = ++autoFollow;
    let next = 0;
    for (;;) {
      if (me !== autoFollow) return;
      let r;
      try { r = await call('job_log', { id, from: next }); } catch { await new Promise((res) => setTimeout(res, 3000)); continue; }
      next = r.next;
      for (const l of r.lines) logAppend(`<span class="sl">${h(l)}</span>`, 'stream');
      // The server's list is the truth: a .zip adds the programs it held after it.
      if (r.job.files?.length) A.files = r.job.files.map((f) => ({ path: f.path, status: f.status, detail: f.detail }));
      A.dir = r.job.out;
      if (r.job.state !== 'running') {
        A.running = false; A.webJob = null;
        renderAuto();
        const bad = A.files.filter((f) => f.status === 'failed').length;
        toast(`Automatic finished${bad ? `, ${bad} failed` : ''}.`, { label: 'Download results', run: () => download(A.dir) });
        refreshRuns();
        return;
      }
      renderAuto();
      await new Promise((res) => setTimeout(res, 1000));
    }
  }

  window.rekitWebAuto = async () => {
    if (A.running) {
      A.stop = true;
      if (A.webJob) await call('job_cancel', { id: A.webJob }).catch(() => {});
      renderAuto();
      return;
    }
    A.running = true; A.stop = false;
    A.files.forEach((f) => { f.status = 'queued'; f.detail = ''; });
    renderAuto();
    let r;
    try {
      r = await call('auto_start', { files: A.files.map((f) => f.path), steps: [...A.on], native_args: nativeArgs(), tool_args: toolArgs() });
    } catch (e) {
      toast(h(e)); A.running = false; renderAuto(); return;
    }
    A.webJob = r.job.id; A.dir = r.job.out;
    toast('Automatic is running on the server. You can close this tab; it keeps going, and Runs shows how it\'s doing.');
    refreshRuns();
    followAuto(r.job.id);
  };

  async function showAuto(id) {
    let r;
    try { r = await call('job_log', { id, from: 0 }); } catch (e) { toast(h(e)); return; }
    A.files = (r.job.files || []).map((f) => ({ path: f.path, status: f.status, detail: f.detail }));
    A.running = r.job.state === 'running'; A.webJob = id; A.dir = r.job.out;
    act('automatic');
    renderAuto();
    if (A.running) followAuto(id);
  }

  // ---------------------------------------------------------- Recover, from Runs
  // A Recover started earlier (maybe from another tab or before the phone
  // slept): follow it if it's still going, then show what it wrote.
  async function showRecover(id) {
    let r;
    try { r = await call('job_log', { id, from: 0 }); } catch (e) { toast(h(e)); return; }
    if (R.running) { toast('A Recover is already showing here.'); return; }
    R.file = r.job.file; R.out = r.job.out; R.det = null;
    $('#recover').hidden = false;
    $('#rec-kind').textContent = '…';
    $('#rec-open').hidden = true; $('#rec-agent').hidden = true; $('#rec-where').hidden = true;
    $('#rec-run').hidden = false; $('#rec-run').disabled = true;
    $('#rec-foot').textContent = '';
    let result = r.result;
    if (!result) {
      R.running = true;
      $('#rec-body').innerHTML = `<div><span class="mono strong">${h(fileName(R.file))}</span></div><div class="more" id="rec-spin"><span class="spinner"></span>Recovering… It runs on the server: you can close this page and find it later in Runs.</div>`;
      try { result = await W.followJob(id, null); } catch (e) { result = { ok: false, stdout: '', stderr: 'error: ' + e }; }
      R.running = false;
    }
    if (!result.ok) {
      $('#rec-body').innerHTML = `<div><span class="mono strong">${h(fileName(R.file))}</span></div><p class="bad small">${h(errorOf(result))}</p>`;
      return;
    }
    let j = {}; try { j = JSON.parse(result.stdout); } catch { /* text output */ }
    R.out = j.dir || R.out;
    renderRecoverResult(j);
    refreshRuns();
  }

  // ---------------------------------------------------------- Files
  const filesDlg = dialog('web-files', 'Files on your server');
  const KIND = { upload: 'Upload', export: 'Export', automatic: 'Automatic' };
  let confirmDel = null;

  async function refreshFiles() {
    const body = document.getElementById('web-files-body');
    let l;
    try { l = await call('files_list', {}); } catch (e) { body.innerHTML = `<p class="bad">${h(e)}</p>`; return; }
    document.getElementById('web-files-sub').textContent = `${fmtSize(l.total)} used · ${l.keep_days ? `untouched folders are deleted after ${l.keep_days} days` : 'kept until you delete them'}`;
    if (!l.items.length) { body.innerHTML = '<p class="muted">Nothing here yet. Files you open, exports and Automatic results show up here.</p>'; return; }
    body.innerHTML = l.items.map((it, i) => {
      const progs = it.entries.filter((e) => !e.dir);
      const names = it.entries.map((e) => `<span class="mono small">${h(e.name)}${e.dir ? '/' : ''}</span>`).join(' ');
      const left = it.expires ? Math.max(0, Math.ceil((it.expires * 1000 - Date.now()) / 86400000)) : null;
      const actions = [
        it.kind === 'upload' && progs.length ? `<button class="link" data-open="${i}">Open${progs.length > 1 ? ` all ${progs.length}` : ''}</button>` : '',
        it.kind === 'upload' && progs.length === 1 ? `<button class="link" data-recover="${i}">Recover source</button>` : '',
        `<button class="link" data-zip="${i}">Download (.zip)</button>`,
        `<button class="link ${confirmDel === it.path ? 'bad' : ''}" data-del="${i}">${confirmDel === it.path ? 'Delete for good?' : 'Delete'}</button>`,
      ].join('');
      return `<div class="web-run"><div class="web-run-top"><span class="chip">${KIND[it.kind] || it.kind}</span><span class="web-names">${names || '<span class="muted small">empty</span>'}</span><span class="grow"></span><span class="muted small">${h(fmtSize(it.size))} · ${h(fmtTime(it.modified))}${left != null ? ` · ${left} day${left === 1 ? '' : 's'} left` : ''}</span></div><div class="web-actions">${actions}</div></div>`;
    }).join('');
    const item = (b, k) => l.items[+b.dataset[k]];
    body.querySelectorAll('[data-open]').forEach((b) => { b.onclick = () => { filesDlg.hidden = true; openMany(item(b, 'open').entries.filter((e) => !e.dir).map((e) => e.path)); }; });
    body.querySelectorAll('[data-recover]').forEach((b) => { b.onclick = () => { filesDlg.hidden = true; startRecover(item(b, 'recover').entries.find((e) => !e.dir).path); }; });
    body.querySelectorAll('[data-zip]').forEach((b) => { b.onclick = () => download(item(b, 'zip').path); });
    body.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        const it = item(b, 'del');
        if (confirmDel !== it.path) { confirmDel = it.path; refreshFiles(); return; }
        confirmDel = null;
        try { await call('files_delete', { path: it.path }); } catch (e) { toast(h(e)); }
        refreshFiles();
      };
    });
  }

  // ---------------------------------------------------------- Clean up / Make it build on the server
  // The run is a job on the server (it keeps going when the tab closes); this
  // follows its log and cost and hands back what it found at the end.
  let agentJob = null;
  let agentFollow = 0;
  async function followAgent(id, from = 0) {
    const me = ++agentFollow;
    let next = from;
    for (;;) {
      if (me !== agentFollow) throw new Error('Followed somewhere else.');
      let r;
      try { r = await call('job_log', { id, from: next }); } catch (e) {
        if (/no longer kept/.test(String(e))) throw new Error(String(e));
        await new Promise((res) => setTimeout(res, 3000));
        continue;
      }
      next = r.next;
      r.lines.forEach((l) => agentLine(l));
      if (r.job.usage) agentUsage(r.job.usage);
      if (r.job.state !== 'running') {
        refreshRuns();
        let o = null;
        try { o = JSON.parse(r.result?.stdout || 'null'); } catch { /* not JSON */ }
        if (o && o.stopped) return o;
        if (r.job.state === 'cancelled' || r.job.state === 'interrupted') return { stopped: 'cancelled', summary: r.job.state === 'interrupted' ? 'The server restarted during the run.' : '', usage: r.job.usage, dir: r.job.out };
        throw new Error((o && o.error) || r.job.error || 'The run failed.');
      }
      await new Promise((res) => setTimeout(res, 1000));
    }
  }

  window.rekitWebAgent = {
    async start(dir, options) {
      const r = await call('agent_start', { dir, options });
      agentJob = r.job.id;
      toast('Claude is working on the server. You can close this tab; it keeps going, and Runs shows how it\'s doing.');
      refreshRuns();
      return followAgent(agentJob);
    },
    cancel() { if (agentJob) call('job_cancel', { id: agentJob }).catch(() => {}); },
  };

  // From Runs: a run still going (follow it) or finished (show what it did).
  async function showAgent(id) {
    let r;
    try { r = await call('job_log', { id, from: 0 }); } catch (e) { toast(h(e)); return; }
    const a = r.job.agent || {};
    if (G.running) { toast('Another Claude run is showing. Wait for it to finish.'); return; }
    G.dir = a.source || G.dir; G.mode = a.mode || G.mode; G.model = a.model || G.model; G.lines = []; G.usage = r.job.usage;
    agentJob = id;
    if (r.job.state === 'running') {
      G.running = true; G.result = null;
      document.getElementById('agent').hidden = false;
      renderAgent();
      try { G.result = await followAgent(id); } catch (e) { G.result = { stopped: 'error', error: String(e.message || e), usage: G.usage }; }
      G.running = false;
      renderAgent();
      return;
    }
    G.lines = r.lines.slice();
    let o = null;
    try { o = JSON.parse(r.result?.stdout || 'null'); } catch { /* not JSON */ }
    G.result = o && o.stopped ? o : { stopped: r.job.state === 'cancelled' ? 'cancelled' : 'error', error: r.job.error || (o && o.error) || '', usage: r.job.usage, dir: r.job.out };
    document.getElementById('agent').hidden = false;
    renderAgent();
  }

  // "Choose folder": the source folders already on the server.
  const pick = dialog('web-pick', 'Pick a source folder');
  window.rekitWebPickSource = () => new Promise(async (resolve) => {
    const body = document.getElementById('web-pick-body');
    let done = false;
    const finish = (v) => { if (done) return; done = true; pick.hidden = true; obs.disconnect(); resolve(v); };
    const obs = new MutationObserver(() => { if (pick.hidden) finish(null); });
    obs.observe(pick, { attributes: true, attributeFilter: ['hidden'] });
    body.innerHTML = '<div class="more"><span class="spinner"></span>Loading…</div>';
    pick.hidden = false;
    let l;
    try { l = await call('files_list', {}); } catch (e) { body.innerHTML = `<p class="bad">${h(e)}</p>`; return; }
    const dirs = [];
    for (const it of l.items) for (const e of it.entries) if (e.dir) dirs.push({ path: e.path, name: e.name, kind: it.kind, modified: it.modified });
    document.getElementById('web-pick-sub').textContent = 'Exports, recovered source and Automatic results';
    if (!dirs.length) { body.innerHTML = '<p class="muted">No source folders yet. Export source or Recover source first; their folders show up here.</p>'; return; }
    body.innerHTML = dirs.map((d, i) => `<div class="web-run"><div class="web-run-top"><span class="chip">${KIND[d.kind] || h(d.kind)}</span><span class="mono">${h(d.name)}/</span><span class="grow"></span><span class="muted small">${h(fmtTime(d.modified))}</span><button class="primary sm" data-pick="${i}">Use</button></div></div>`).join('');
    body.querySelectorAll('[data-pick]').forEach((b) => { b.onclick = () => finish(dirs[+b.dataset.pick].path); });
  });

  // ---------------------------------------------------------- buttons, start-up
  document.addEventListener('DOMContentLoaded', () => {
    const signout = document.querySelector('.web-signout');
    const mk = (text, title, fn) => {
      const b = document.createElement('button');
      b.className = 'secondary web-signout';
      b.textContent = text;
      b.title = title;
      b.onclick = fn;
      signout?.parentNode.insertBefore(b, signout);
      return b;
    };
    mk('Files', 'Uploads and results kept on the server', () => { confirmDel = null; filesDlg.hidden = false; refreshFiles(); });
    runsBtn = mk('Runs', 'Decompiles, exports and Automatic runs, also ones still going after you closed the tab', () => { runs.hidden = false; refreshRuns(); });
    // Runs still going from before (another tab, or before a reload)?
    call('jobs_list', {}).then((list) => {
      jobs = list;
      badge();
      const live = list.filter((j) => j.state === 'running');
      if (live.length) {
        toast(`${live.length === 1 ? `“${h(live[0].label)}” is` : `${live.length} runs are`} still running on the server.`, { label: 'Show runs', run: () => { runs.hidden = false; refreshRuns(); } });
        refreshRuns();
      }
    }).catch(() => {});
  });
})();
