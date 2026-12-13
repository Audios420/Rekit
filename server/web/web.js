// rekit in a web browser: stands in for the desktop app's Rust side
// (window.__TAURI__), so the window's screens (app.js) run unchanged.
//   invoke(cmd)      -> POST /api/invoke/<cmd> on the rekit-web server
//   rekit_stream     -> the same, read line by line as rekit prints progress
//   long runs        -> a job on the server, followed with short requests (Runs)
//   dialog.open      -> pick files and upload them (or make a new output folder)
//   drag and drop    -> files dropped on the page are uploaded the same way
//   open_folder      -> downloads the folder as a .zip
'use strict';

(() => {
  window.REKIT_WEB = true;
  const HDR = { 'Content-Type': 'application/json', 'X-Rekit': '1' };
  const listeners = new Map(); // event name -> [callback]
  const emit = (name, payload) => (listeners.get(name) || []).forEach((cb) => { try { cb({ payload }); } catch (e) { console.error(e); } });
  const h = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function signedOut() {
    if (document.getElementById('web-signedout')) return;
    const d = document.createElement('div');
    d.id = 'web-signedout';
    d.className = 'overlay';
    d.innerHTML = '<div class="dialog web-card"><div class="dialog-body column"><b>You were signed out.</b><span class="muted small">Your files are still on the server.</span><button class="primary" id="web-signin">Sign in again</button></div></div>';
    document.body.appendChild(d);
    document.getElementById('web-signin').onclick = () => { location.href = '/login'; };
  }

  // What a proxy in front of the server (Cloudflare, Caddy) says when rekit-web
  // didn't answer in time or isn't running, in words.
  const PROXY = {
    502: "The rekit server isn't answering (HTTP 502). It may be restarting; try again in a minute.",
    503: "The rekit server isn't answering (HTTP 503). It may be restarting; try again in a minute.",
    504: 'The server took too long to answer (HTTP 504). If this was a long run, it may still be going on the server: check Runs.',
    520: 'The rekit server gave an answer Cloudflare could not read (HTTP 520). Try again; if it keeps happening, check the server.',
    521: "Cloudflare couldn't reach the rekit server (HTTP 521). It may be restarting; try again in a minute.",
    522: "Cloudflare couldn't reach the rekit server in time (HTTP 522). It may be restarting; try again in a minute.",
    523: "Cloudflare couldn't reach the rekit server (HTTP 523). Check that the server is running.",
    524: "The server took longer than Cloudflare waits (100 seconds) to answer (HTTP 524). If this was a long run, it's probably still going on the server: check Runs.",
  };

  async function errorText(r) {
    if (r.status === 401) signedOut();
    try { const j = await r.json(); if (j.error) return j.error; } catch { /* a proxy's own page */ }
    return PROXY[r.status] || `HTTP ${r.status}`;
  }

  async function call(cmd, args) {
    let r;
    try {
      r = await fetch(`/api/invoke/${encodeURIComponent(cmd)}`, { method: 'POST', headers: HDR, body: JSON.stringify(args ?? {}), credentials: 'same-origin' });
    } catch (e) {
      throw `Couldn't reach the rekit server (${e.message || e}).`;
    }
    if (!r.ok) throw await errorText(r);
    // A slow answer comes as spaces while the server works, then the JSON; a
    // failure that late is marked inside it (server/src/keepalive.rs).
    let j;
    try { j = await r.json(); } catch { throw 'The connection to the server closed before it answered. If this was a long run, check Runs.'; }
    if (r.headers.get('x-rekit-slow') && j && typeof j === 'object' && '__rekit_error' in j) throw j.__rekit_error;
    return j;
  }

  // ---------------------------------------------------------- long runs
  // Recover, Export source and Decompile can take many minutes on a big file,
  // longer than Cloudflare and other proxies keep a request open. So they start
  // as a job on the server (it shows in Runs and keeps going if this tab closes)
  // and the page follows it with short requests, retrying through network
  // blips and a phone going to sleep.
  const LONG = ['decompile', 'export', 'recover'];
  const isLong = (args) => LONG.includes(args?.[0]) && !args.includes('--detect');
  const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

  async function followJob(id, clientId) {
    let next = 0;
    let since = 0; // when the server stopped answering
    for (;;) {
      let r;
      try {
        r = await call('job_log', { id, from: next });
        since = 0;
      } catch (e) {
        const msg = String(e);
        if (/no longer kept/.test(msg) || document.getElementById('web-signedout')) throw msg;
        since = since || Date.now();
        // Keep trying for a good while: the run itself keeps going on the server.
        if (Date.now() - since > 5 * 60 * 1000) throw `Lost touch with the rekit server (${msg}). The run keeps going there: open Runs to see how it ends.`;
        await sleep(3000);
        continue;
      }
      if (clientId != null) for (const text of r.lines || []) emit('rekit-line', { id: clientId, text });
      next = r.next ?? next;
      if (r.result) return r.result;
      await sleep(document.hidden ? 4000 : (r.lines || []).length ? 700 : 1500);
    }
  }

  async function longRun(args, clientId) {
    const r = await call('job_start', { args, id: clientId ?? undefined });
    if (clientId != null) for (const text of r.lines || []) emit('rekit-line', { id: clientId, text });
    return followJob(r.job.id, clientId);
  }

  // rekit's progress lines arrive as they're printed; the last line is the result.
  async function stream(args) {
    let r;
    try {
      r = await fetch('/api/invoke/rekit_stream', { method: 'POST', headers: HDR, body: JSON.stringify(args), credentials: 'same-origin' });
    } catch (e) {
      throw `Couldn't reach the rekit server (${e.message || e}).`;
    }
    if (!r.ok) throw await errorText(r);
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (value) buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf('\n')) >= 0) {
        const text = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        if (!text.trim()) continue;
        let m;
        try { m = JSON.parse(text); } catch { continue; }
        if (m.result) return m.result;
        if (typeof m.line === 'string') emit('rekit-line', { id: args.id, text: m.line });
      }
      if (done) break;
    }
    throw 'The connection to the server closed before rekit finished.';
  }

  function download(path) {
    const a = document.createElement('a');
    a.href = '/api/download?path=' + encodeURIComponent(path);
    a.download = '';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  async function invoke(cmd, args) {
    if (cmd === 'open_folder') { download(args.path); return null; }
    if (cmd === 'open_release') { window.open(args.url, '_blank', 'noopener'); return null; }
    if (cmd === 'rekit_stream') return isLong(args.args) ? longRun(args.args, args.id) : stream(args);
    if (cmd === 'rekit' && isLong(args.args)) return longRun(args.args, null);
    return call(cmd, args);
  }

  // ---------------------------------------------------------- uploads
  let box = null;
  function progress(html) {
    if (!box) {
      box = document.createElement('div');
      box.id = 'web-upload';
      box.className = 'web-upload';
      box.setAttribute('role', 'status');
      document.body.appendChild(box);
    }
    box.hidden = !html;
    if (html) box.innerHTML = html;
  }

  let current = null; // the upload in progress, for Cancel
  function uploadOne(file, dir, n, total) {
    return new Promise((resolve, reject) => {
      const x = new XMLHttpRequest();
      current = x;
      const q = `name=${encodeURIComponent(file.name)}${dir ? `&dir=${encodeURIComponent(dir)}` : ''}`;
      x.open('POST', '/api/upload?' + q);
      x.setRequestHeader('X-Rekit', '1');
      x.setRequestHeader('Content-Type', 'application/octet-stream');
      const label = `${total > 1 ? `${n} of ${total}: ` : ''}${h(file.name)}`;
      const show = (pct) => progress(`<span class="spinner"></span><span>Uploading <b class="mono">${label}</b> ${pct}%</span><button class="link" id="web-up-cancel">Cancel</button>`);
      show(0);
      document.getElementById('web-up-cancel').onclick = () => x.abort();
      x.upload.onprogress = (e) => {
        if (!e.lengthComputable) return;
        const el = box.querySelector('span:nth-child(2)');
        if (el) el.innerHTML = `Uploading <b class="mono">${label}</b> ${Math.floor((e.loaded / e.total) * 100)}%`;
      };
      x.onload = () => {
        let j = {};
        try { j = JSON.parse(x.responseText); } catch { /* not JSON */ }
        if (x.status === 401) signedOut();
        if (x.status >= 200 && x.status < 300 && j.path) resolve(j.path);
        else reject(j.error || `Upload failed (HTTP ${x.status}).`);
      };
      x.onerror = () => reject('Upload failed: the server could not be reached.');
      x.onabort = () => reject('cancelled');
      x.send(file);
    });
  }

  // Uploads files into one new folder on the server; returns their server paths.
  async function upload(files) {
    const paths = [];
    let dir = '';
    try {
      for (let i = 0; i < files.length; i++) {
        const p = await uploadOne(files[i], dir, i + 1, files.length);
        dir = p.slice(0, p.lastIndexOf('/'));
        paths.push(p);
      }
    } catch (e) {
      progress('');
      if (e !== 'cancelled') { progress(`<span class="bad">${h(e)}</span><button class="link" id="web-up-close">OK</button>`); document.getElementById('web-up-close').onclick = () => progress(''); }
      return paths.length ? paths : null;
    } finally {
      current = null;
    }
    progress('');
    return paths;
  }

  function pickFiles(multiple) {
    return new Promise((resolve) => {
      const input = document.createElement('input');
      input.type = 'file';
      input.multiple = !!multiple;
      input.hidden = true;
      document.body.appendChild(input);
      let done = false;
      const finish = async (files) => {
        if (done) return;
        done = true;
        input.remove();
        if (!files || !files.length) { resolve(null); return; }
        const paths = await upload(Array.from(files));
        resolve(paths && paths.length ? (multiple ? paths : paths[0]) : null);
      };
      input.addEventListener('change', () => finish(input.files));
      input.addEventListener('cancel', () => finish(null));
      input.click();
    });
  }

  const dialog = {
    async open(opts = {}) {
      // "Where should it go?": a new folder on the server; the result is downloaded afterwards.
      if (opts.directory) return call('new_out_dir', {});
      return pickFiles(opts.multiple);
    },
  };

  // ---------------------------------------------------------- drag and drop
  const dropHandlers = [];
  const dropEvent = (type, e, paths) => {
    const r = window.devicePixelRatio || 1;
    const payload = { type, paths, position: e ? { x: e.clientX * r, y: e.clientY * r } : null };
    dropHandlers.forEach((cb) => cb({ payload }));
  };
  const hasFiles = (e) => Array.from(e.dataTransfer?.types || []).includes('Files');
  let depth = 0;
  window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); depth++; dropEvent('enter', e); });
  window.addEventListener('dragover', (e) => { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; dropEvent('over', e); });
  window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) dropEvent('leave', e); });
  window.addEventListener('drop', async (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    depth = 0;
    const files = Array.from(e.dataTransfer.files || []).filter((f) => f.size > 0 || f.type);
    dropEvent('leave', e);
    if (!files.length || current) return;
    const at = { clientX: e.clientX, clientY: e.clientY };
    const paths = await upload(files);
    if (paths && paths.length) dropEvent('drop', at, paths);
  });

  // For web-panels.js.
  window.rekitWeb = { call, h, download, followJob };

  window.__TAURI__ = {
    core: { invoke },
    event: {
      listen(name, cb) {
        if (!listeners.has(name)) listeners.set(name, []);
        listeners.get(name).push(cb);
        return Promise.resolve(() => listeners.set(name, listeners.get(name).filter((c) => c !== cb)));
      },
    },
    dialog,
    webview: { getCurrentWebview: () => ({ onDragDropEvent(cb) { dropHandlers.push(cb); return Promise.resolve(() => {}); } }) },
  };


  // ---------------------------------------------------------- updates (Settings)
  // update.sh on the server does the updating; the site only shows its status
  // and asks it to check or update.
  let upd = null;
  let updTimer = null;
  let restarting = false;
  const ago = (iso) => {
    const t = Date.parse(iso);
    if (!t) return '';
    const m = Math.round((Date.now() - t) / 60000);
    return m < 1 ? 'just now' : m < 60 ? `${m} min ago` : m < 1440 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} days ago`;
  };
  const day = (iso) => { const t = Date.parse(iso); return t ? new Date(t).toLocaleDateString() : ''; };

  function renderUpdates() {
    const text = document.getElementById('web-upd-text');
    if (!text) return;
    const go = document.getElementById('web-upd-go');
    const check = document.getElementById('web-upd-check');
    const note = document.getElementById('web-upd-note');
    const s = upd || {};
    const busy = s.pending || s.state === 'checking' || s.state === 'updating';
    go.hidden = true;
    check.disabled = !!busy || s.set_up === false;
    if (!upd) { text.textContent = 'Checking…'; note.textContent = ''; return; }
    if (s.set_up === false) {
      text.innerHTML = '<span class="warn">Automatic updates aren\'t set up on this server.</span>';
      note.textContent = 'Whoever runs your server can turn them on by running server/deploy.sh (see server/README-FOR-AI-AGENT.md, Updates).';
      return;
    }
    const cur = s.current && s.current !== 'unknown' ? `version ${h(s.current.slice(0, 7))}${s.current_date ? ` from ${h(day(s.current_date))}` : ''}` : 'this version';
    const newest = s.latest_subject ? `“${h(s.latest_subject)}”${s.latest_date ? ` (${h(day(s.latest_date))})` : ''}` : '';
    if (s.pending) text.innerHTML = '<span class="spinner tiny"></span> Asking the updater…';
    else if (s.state === 'checking' || s.state === 'updating') text.innerHTML = `<span class="spinner tiny"></span> ${h(s.message || 'Working…')}`;
    else if (s.state === 'available') { text.innerHTML = `<b>A newer version is ready:</b> ${newest}. You have ${cur}.`; go.hidden = false; }
    else if (s.state === 'failed') text.innerHTML = `<span class="bad">${h(s.message || 'The last update failed.')}</span> You have ${cur}.`;
    else if (s.state === 'up-to-date') text.innerHTML = `<span class="ok">Up to date:</span> ${cur}${s.current_subject ? `, “${h(s.current_subject)}”` : ''}.`;
    else text.innerHTML = `You have ${cur}. Press Check now to look for a newer one.`;
    note.textContent = `${s.auto ? 'Rekit updates itself every night (around 3:30 server time) when there\'s a newer version.' : 'Nightly automatic updates are off (REKIT_AUTO_UPDATE=0).'}`
      + ' An update rebuilds Rekit while it keeps working, then restarts it. You stay signed in; a run still going at that moment is stopped and shows as interrupted in Runs.'
      + (s.checked_at ? ` Last checked ${ago(s.checked_at)}.` : '');
  }

  function waitForRestart() {
    if (restarting) return;
    restarting = true;
    const d = document.createElement('div');
    d.className = 'overlay';
    d.innerHTML = '<div class="dialog web-card"><div class="dialog-body column"><b><span class="spinner tiny"></span> Rekit is restarting on the new version…</b><span class="muted small">This page reloads by itself when it\'s back, usually within a minute.</span></div></div>';
    document.body.appendChild(d);
    let seenDown = false;
    const poll = async () => {
      try {
        const r = await fetch('/healthz', { cache: 'no-store' });
        if (r.ok && seenDown) { location.reload(); return; }
        if (!r.ok) seenDown = true;
        // A restart signs everyone out, so a 401 means it already happened.
        if (r.ok) {
          const a = await fetch('/api/invoke/app_info', { method: 'POST', headers: HDR, body: '{}', credentials: 'same-origin' });
          if (a.status === 401) { location.reload(); return; }
        }
      } catch { seenDown = true; }
      // If it never went down (the update failed and was rolled back), stop waiting after a while.
      if (!seenDown && (poll.n = (poll.n || 0) + 1) > 100) { d.remove(); restarting = false; refreshUpdates(); return; }
      setTimeout(poll, 3000);
    };
    setTimeout(poll, 2000);
  }

  async function refreshUpdates() {
    try { upd = await call('update_status', {}); } catch (e) {
      // The server going away mid-update is the restart.
      if (upd && upd.state === 'updating') { waitForRestart(); return; }
      upd = { state: 'failed', message: String(e), set_up: true };
    }
    renderUpdates();
    showUpdateBar();
    clearTimeout(updTimer);
    const open = !document.getElementById('settings')?.hidden;
    const busy = upd && (upd.pending || upd.state === 'checking' || upd.state === 'updating');
    if (busy && upd.state === 'updating' && /restart/i.test(upd.message || '')) { waitForRestart(); return; }
    if (busy || (open && upd)) updTimer = setTimeout(refreshUpdates, busy ? 2500 : 30000);
  }

  async function askUpdater(action) {
    try { upd = await call('update_request', { action }); } catch (e) { upd = { ...(upd || {}), state: 'failed', message: String(e) }; }
    renderUpdates();
    clearTimeout(updTimer);
    updTimer = setTimeout(refreshUpdates, 1500);
  }

  // A bar under the menu when the server has a newer version ready.
  function showUpdateBar() {
    const bar = document.getElementById('update-bar');
    if (!bar) return;
    if (!upd || upd.state !== 'available' || sessionStorage.getItem('rekit-web-upd-hide') === (upd.latest || '1')) { if (bar.dataset.web) bar.hidden = true; return; }
    bar.dataset.web = '1';
    bar.innerHTML = '<b>A newer version of Rekit is ready on your server.</b><div class="grow"></div>'
      + '<button class="primary sm" id="web-bar-go">Update now</button><button class="link small" id="web-bar-hide">Not now</button>';
    bar.hidden = false;
    document.getElementById('web-bar-go').onclick = () => { bar.hidden = true; openUpdates(); askUpdater('update'); };
    document.getElementById('web-bar-hide').onclick = () => { sessionStorage.setItem('rekit-web-upd-hide', upd.latest || '1'); bar.hidden = true; };
  }

  // Settings, scrolled to Updates.
  function openUpdates() {
    if (typeof act === 'function') act('settings');
    const t = document.getElementById('web-upd-text');
    if (t) t.closest('.field')?.scrollIntoView({ block: 'center' });
  }

  // Help › Check for updates (onboard.js hands it over on the web).
  window.rekitWebCheckUpdates = () => {
    openUpdates();
    if (!upd || upd.set_up !== false) askUpdater('check');
  };

  function wireUpdates() {
    const settings = document.getElementById('settings');
    const aiHead = settings && settings.querySelector('h2.set-sec');
    if (!aiHead) return;
    const sec = document.createElement('div');
    sec.innerHTML = '<h2 class="label set-sec">UPDATES</h2><div class="field web-upd"><p class="small" id="web-upd-text"></p>'
      + '<span class="row2"><button class="secondary" id="web-upd-check">Check now</button><button class="primary" id="web-upd-go" hidden>Update now</button></span>'
      + '<span class="muted small" id="web-upd-note"></span></div>';
    while (sec.firstChild) aiHead.parentNode.insertBefore(sec.firstChild, aiHead);
    document.getElementById('web-upd-check').onclick = () => askUpdater('check');
    document.getElementById('web-upd-go').onclick = () => askUpdater('update');
    // Refresh whenever Settings opens.
    new MutationObserver(() => { if (!settings.hidden) refreshUpdates(); }).observe(settings, { attributes: true, attributeFilter: ['hidden'] });
    refreshUpdates();
  }

  // ---------------------------------------------------------- Settings › Claude connector
  // rekit as a custom connector in Claude (server/src/mcp.rs and oauth.rs).
  function wireConnector() {
    const settings = document.getElementById('settings');
    const body = settings && settings.querySelector('.dialog-body');
    if (!body) return;
    const sec = document.createElement('div');
    sec.className = 'column';
    sec.innerHTML = '<h2 class="label set-sec">CLAUDE CONNECTOR</h2>'
      + '<p class="small">Use rekit from Claude with your own Claude plan: in Claude, open <b>Settings › Connectors › Add custom connector</b>, name it rekit, and paste this address. Claude then sends you here to approve it with rekit\'s password.</p>'
      + '<span class="row2"><input id="web-mcp-url" class="mono" readonly><button class="secondary" id="web-mcp-copy">Copy</button></span>'
      + '<span class="muted small" id="web-mcp-note"></span><div class="small" id="web-mcp-clients"></div>';
    body.appendChild(sec);
    const fill = async () => {
      let r;
      try { r = await call('mcp_info', {}); } catch (e) { document.getElementById('web-mcp-note').textContent = String(e.message || e); return; }
      document.getElementById('web-mcp-url').value = r.url;
      document.getElementById('web-mcp-note').textContent = !r.enabled ? 'Turned off on this server (REKIT_MCP=0).'
        : r.public_url_set ? '' : 'If this address is wrong (for example behind another proxy), set REKIT_PUBLIC_URL on the server.';
      const box = document.getElementById('web-mcp-clients');
      const list = r.clients || [];
      box.innerHTML = !list.length ? '<p class="muted">Nothing connected yet.</p>'
        : `<p>Connected:</p>${list.map((c) => `<div class="row2 web-mcp-client"><span>${h(c.name)} <span class="muted">· ${h(c.redirect || '')} · last used ${new Date(c.last_used * 1000).toLocaleString()}</span></span><button class="secondary" data-mcp-revoke="${h(c.id)}">Disconnect</button></div>`).join('')}`;
      box.querySelectorAll('[data-mcp-revoke]').forEach((b) => { b.onclick = async () => { await call('mcp_revoke', { id: b.dataset.mcpRevoke }).catch(() => {}); fill(); }; });
    };
    document.getElementById('web-mcp-copy').onclick = () => {
      const i = document.getElementById('web-mcp-url');
      i.select();
      navigator.clipboard?.writeText(i.value).then(() => toast('Connector address copied.')).catch(() => document.execCommand('copy'));
    };
    new MutationObserver(() => { if (!settings.hidden) fill(); }).observe(settings, { attributes: true, attributeFilter: ['hidden'] });
  }

  // ---------------------------------------------------------- the page, for a server
  document.addEventListener('DOMContentLoaded', () => {
    document.body.classList.add('web');
    // Tools are set up on the server (see server/README.md), not from the browser.
    for (const id of ['set-ghidra', 'set-ilspy', 'set-updates']) {
      const f = document.getElementById(id)?.closest('.field');
      if (f) f.hidden = true;
    }
    const keyNote = Array.from(document.querySelectorAll('#settings p.muted.small')).find((p) => p.textContent.includes('Credential Manager'));
    if (keyNote) keyNote.textContent = "Explain sends the function's decompiled code, disassembly and the names of its callers and callees to the first agent that answers, only when you click it. Clean up and Make it build send the source folder you pick, and run on the server. Keys are kept on your server, readable only by rekit, and are never sent back to the browser. A local model (Ollama, LM Studio) must be reachable from the server: from Docker, use http://host.docker.internal:11434/v1. Get an Anthropic key at console.anthropic.com.";
    const rename = (id, text) => { const b = document.getElementById(id); if (b) b.textContent = text; };
    const foot = document.querySelector('.drops-foot');
    if (foot) foot.textContent = 'Files go only to your own rekit server.';
    rename('auto-open', 'Download results (.zip)');
    rename('rec-open', 'Download source (.zip)');
    rename('ag-open', 'Download (.zip)');
    // Sign out, at the right of the menu bar.
    const bar = document.querySelector('.menubar');
    if (bar) {
      const b = document.createElement('button');
      b.className = 'secondary web-signout';
      b.textContent = 'Sign out';
      b.title = 'Sign out of rekit on this browser';
      b.onclick = async () => {
        await fetch('/api/logout', { method: 'POST', headers: HDR, credentials: 'same-origin' }).catch(() => {});
        location.href = '/login';
      };
      bar.appendChild(b);
    }
    wireUpdates();
    wireConnector();
    // Toasts say "Open folder"; here that downloads it.
    new MutationObserver(() => {
      document.querySelectorAll('#toast .act').forEach((b) => { if (b.textContent === 'Open folder') b.textContent = 'Download .zip'; });
    }).observe(document.getElementById('toast') || document.body, { childList: true, subtree: true });
  });
})();
