// rekit desktop window. Every analysis is a `rekit ... --json` run through the
// Rust side (src/main.rs), so this file only draws what rekit returns.
'use strict';

const T = window.__TAURI__;
const invoke = (cmd, args) => (T ? T.core.invoke(cmd, args) : window.REKIT_MOCK.invoke(cmd, args));
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// The web version (server/) runs rekit on a Linux server, whatever the browser's computer.
const sep = window.REKIT_WEB ? '/' : navigator.userAgent.includes('Windows') ? '\\' : '/';
const baseName = (p) => p.split(/[\\/]/).pop();
const stemOf = (p) => baseName(p).replace(/\.[^.]+$/, '');
const shortAddr = (a) => a.replace(/^0x/, '').slice(-8);
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const toNum = (a) => { try { return BigInt(a); } catch { return null; } };

// ------------------------------------------------------------ settings, recent
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem('rekit.' + k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem('rekit.' + k, JSON.stringify(v)); } catch { /* private mode */ } },
};
// updates: check GitHub once a day for a newer release (notify only; see onboard.js).
let settings = { aiModel: 'claude-opus-5-5', aiEffort: 'medium', ...store.get('settings', { ghidra: '', ilspy: '', engine: '', updates: true }) };
const toolArgs = () => [...(settings.ghidra ? ['--ghidra', settings.ghidra] : []), ...(settings.ilspy ? ['--ilspy', settings.ilspy] : [])];
// Which decompiler for native code: '' = rekit decides (Ghidra if installed, else built-in).
const nativeArgs = () => [...toolArgs(), ...(settings.engine ? ['--with', settings.engine] : [])];
const usesGhidra = () => settings.engine === 'ghidra' || (settings.engine !== 'builtin' && !!tools?.ghidra);

// ------------------------------------------------------------ running rekit
let busyCount = 0;
function busy(delta, text) {
  busyCount = Math.max(0, busyCount + delta);
  $('#status').innerHTML = busyCount
    ? `<span class="dot busy"></span> ${esc(text || 'Working…')}`
    : '<span class="dot"></span> Ready';
}

// The log panel. Lines are added in batches, once per frame, so a chatty
// Ghidra run can't flood the window.
const LOG_MAX = 3000;
const logQueue = [];
function logAppend(html, cls) {
  logQueue.push({ html, cls });
  if (logQueue.length === 1) requestAnimationFrame(flushLog);
}
function flushLog() {
  const box = $('#log');
  const atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
  const frag = document.createDocumentFragment();
  for (const { html, cls } of logQueue.splice(0)) {
    const line = document.createElement('div');
    if (cls) line.className = cls;
    line.innerHTML = html;
    frag.appendChild(line);
  }
  box.appendChild(frag);
  while (box.children.length > LOG_MAX) box.firstChild.remove();
  if (atEnd) box.scrollTop = box.scrollHeight;
}
const shownArgs = (args) => args.filter((a) => a !== '--json').map((a) => (/[\\/]/.test(a) && a.length > 3 ? baseName(a) : /\s/.test(a) ? `"${a}"` : a)).join(' ');
function log(args, ok, note) {
  logAppend(`<span class="p">›</span> ${esc(shownArgs(args))} <span class="${ok ? 'r-ok' : 'r-bad'}">${esc(note)}</span>`);
}

// Long runs (decompile, export) stream rekit's progress into the log as it
// comes, show a timer, and can be cancelled.
const jobs = new Map(); // id -> { label, args, t0, last, tab, onLine }
let jobSeq = 0;
if (T?.event?.listen) {
  T.event.listen('rekit-line', (ev) => {
    const { id, text } = ev.payload || {};
    const j = jobs.get(id);
    if (!j) return;
    j.last = text;
    j.lines = (j.lines || 0) + 1;
    // Tag lines with their file when more than one run is going.
    const tag = jobs.size > 1 && j.args[1] ? `<span class="tag">${esc(baseName(j.args[1]))}</span> ` : '';
    logAppend(`${tag}<span class="sl">${esc(text)}</span>`, /^(error|warning)/i.test(text) ? 'stream bad' : 'stream');
    j.onLine?.(text);
    renderJob();
  });
}
function renderJob() {
  const box = $('#job');
  const live = [...jobs.entries()];
  const [id, j] = live[live.length - 1] || [];
  $('#log-cancel').hidden = !j;
  $('#log-cancel').dataset.job = id ?? '';
  if (!j) { box.innerHTML = ''; return; }
  const secs = Math.floor((performance.now() - j.t0) / 1000);
  const time = secs >= 60 ? `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')}` : `${secs} s`;
  box.innerHTML = `<span class="spinner"></span><b>${esc(j.label)}</b><span class="mono">${time}</span>${j.last ? `<span class="mono job-last">${esc(j.last)}</span>` : ''}${live.length > 1 ? `<span class="chip">+${live.length - 1} more</span>` : ''}`;
  if ($('#logpanel').classList.contains('collapsed')) $('#log-toggle').title = j.label;
}
setInterval(() => { if (jobs.size) renderJob(); }, 1000);
function cancelJob(id) {
  if (!jobs.has(id)) return;
  logAppend(`<span class="r-bad">Cancelling ${esc(jobs.get(id).label.toLowerCase())}…</span>`);
  invoke('rekit_cancel', { id }).catch(() => {});
}

// opts.stream: stream progress and allow Cancel. opts.onLine(text) sees each line.
async function run(args, label, opts = {}) {
  const t0 = performance.now();
  busy(+1, label);
  let id = null;
  try {
    let r;
    if (opts.stream) {
      id = ++jobSeq;
      jobs.set(id, { label: label || 'Working', args, t0, tab: 'tab' in opts ? opts.tab : S, onLine: opts.onLine });
      opts.onStart?.(id);
      log(args, true, 'started');
      renderJob();
      r = await invoke('rekit_stream', { id, args });
    } else {
      r = await invoke('rekit', { args });
    }
    const secs = ((performance.now() - t0) / 1000).toFixed(1) + ' s';
    log(args, r.ok, r.cancelled ? `cancelled after ${secs}` : r.ok ? `ok, ${secs}` : errorOf(r));
    return r;
  } catch (e) {
    log(args, false, String(e));
    return { ok: false, stdout: '', stderr: 'error: ' + String(e) };
  } finally {
    if (id != null) { jobs.delete(id); renderJob(); }
    busy(-1);
  }
}

async function runJson(args, label, opts) {
  const r = await run([...args, '--json'], label, opts);
  if (r.cancelled) { const e = new Error('Cancelled.'); e.cancelled = true; throw e; }
  if (!r.ok) throw new Error(errorOf(r));
  try { return JSON.parse(r.stdout); } catch { throw new Error('rekit gave output that is not JSON'); }
}
// With --json, rekit reports a failure as {"ok":false,"error":"..."} on stdout; otherwise as "error: ..." on stderr.
function errorOf(r) {
  if (r.cancelled) return 'cancelled';
  try { const j = JSON.parse(r.stdout); if (j && j.error) return String(j.error); } catch { /* not JSON */ }
  return cleanErr(r.stderr) || (r.stdout || '').trim().split('\n').pop() || 'rekit failed';
}
const cleanErr = (s) => (s || '').trim().split('\n').filter((l) => l.startsWith('error')).map((l) => l.replace(/^error:\s*/, '')).join('\n') || (s || '').trim().split('\n').slice(-12).join('\n');

function toast(html, action) {
  const t = $('#toast');
  t.innerHTML = html + (action ? ` <button class="link act">${esc(action.label)}</button>` : '');
  t.hidden = false;
  if (action) t.querySelector('.act').onclick = action.run;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, action ? 12000 : 5000);
}

// ------------------------------------------------------------ state
// One state per open file (tab). S is the tab on screen; with no tabs it is a
// blank state with no file.
let S = blank();
let tabs = [];
function blank() {
  return { file: null, info: null, infoErr: '', dotnet: false, functions: [], byName: new Map(), imports: [], strings: [],
    notes: { names: {}, comments: {} }, sel: null, view: store.get('view', 'c'), side: 'functions', cache: new Map(), filter: '', loadErr: '',
    loaded: false, loading: false, graphMode: store.get('graphMode', 'blocks'), scroll: {} };
}
let tools = null;

function show(screen) {
  $('#start').hidden = screen !== 'start';
  $('#work').hidden = screen !== 'work';
  $$('[data-needs-file]').forEach((b) => { b.disabled = !S.file; });
}

// ------------------------------------------------------------ start screen
function renderRecent() {
  const list = store.get('recent', []);
  $('#recent-list').innerHTML = list.length
    ? list.map((r, i) => `<button class="recent-item" data-recent="${i}"><span class="mono">${esc(r.name)}</span><span class="muted small">${esc(r.summary)} · ${esc(timeAgo(r.when))}</span></button>`).join('')
    : '<p class="muted small">Files you open show up here.</p>';
  $$('[data-recent]').forEach((b) => { b.onclick = () => openFile(list[+b.dataset.recent].path); });
}
function timeAgo(t) {
  const d = (Date.now() - t) / 86400000;
  return d < 1 ? 'today' : d < 2 ? 'yesterday' : `${Math.floor(d)} days ago`;
}
function addRecent(path, summary) {
  const list = store.get('recent', []).filter((r) => r.path !== path);
  list.unshift({ path, name: baseName(path), summary, when: Date.now() });
  store.set('recent', list.slice(0, 8));
}

async function loadTools() {
  try { tools = await invoke('find_tools', { ghidra: settings.ghidra || null }); } catch { tools = null; }
  const v = await run(['version'], 'Starting');
  $('#version').textContent = v.ok ? v.stdout.trim().replace(/^rekit\s+/, '').split(' ')[0] : '';
  const card = (title, body) => `<div class="tool-card"><b>${title}</b><span class="muted small">${body}</span></div>`;
  const rk = v.ok
    ? `<span class="ok">${esc(v.stdout.trim())}</span>`
    : `<span class="bad">rekit.exe not found next to this app.</span> Reinstall rekit, or set REKIT_BIN.`;
  const gh = tools?.engine
    ? `Disassembly, graphs and C decompile, <span class="ok">built in</span>.${tools?.ghidra ? ' <span class="ok">Ghidra found too</span>, for its fuller analysis.' : ' Ghidra is optional: <button class="link" data-act="settings">Settings</button>.'}`
    : tools?.ghidra
      ? `Disassembly, graphs and Ghidra decompile. <span class="ok">Ghidra found.</span>`
      : `Disassembly and graphs work. <span class="warn">The built-in decompiler is missing:</span> reinstall rekit, or set a Ghidra folder in <button class="link" data-act="settings">Settings</button>.`;
  const il = tools?.ilspy
    ? `Near-original C# with ILSpy. <span class="ok">ilspycmd found.</span>`
    : `Near-original C# with ILSpy. <span class="warn">ilspycmd not installed:</span> <span class="mono">dotnet tool install -g ilspycmd</span>`;
  $('#tool-cards').innerHTML = card('rekit engine', rk) + card('Native C/C++', gh) + card('.NET and Unity', il)
    + card('Many files at once', 'Drop files into <button class="link" data-act="automatic">Automatic</button> and get a report and source project for each.');
  $('#status-tools').textContent = [tools?.engine ? 'Decompiler built in' : null, tools?.ghidra ? 'Ghidra ready' : null, tools?.ilspy ? 'ILSpy ready' : null].filter(Boolean).join(' · ') || 'No decompiler';
}

async function browse(multiple) {
  if (!T) return null;
  return T.dialog.open({ multiple, directory: false, title: multiple ? 'Files to analyze' : 'Open a program',
    filters: [{ name: 'Programs', extensions: ['exe', 'dll', 'com', 'so', 'elf', 'bin', 'out', 'jar', 'class', 'pyc', 'zip', 'love', 'apk', 'aab', 'xapk', 'apks', 'apkm', 'dex', '7z', 'rar', 'cab', 'msi', 'lzh', 'arj'] }, { name: 'All files', extensions: ['*'] }] });
}

// ------------------------------------------------------------ tabs
function saveTabs() {
  store.set('tabs', { files: tabs.map((t) => t.file), active: Math.max(0, tabs.indexOf(S)) });
}

function renderTabStrip() {
  const names = tabs.map((t) => baseName(t.file));
  const dup = (n) => names.filter((x) => x === n).length > 1;
  $('#filetabs').innerHTML = tabs.map((t, i) => {
    const n = names[i];
    const folder = dup(n) ? t.file.split(/[\\/]/).slice(-2, -1)[0] : '';
    const busyTab = t.loading || [...jobs.values()].some((j) => j.tab === t);
    const bad = t.infoErr ? ' bad' : '';
    return `<div class="ftab${t === S ? ' on' : ''}${bad}" role="tab" aria-selected="${t === S}" tabindex="${t === S ? 0 : -1}" data-tab="${i}" title="${esc(t.file)}">`
      + `${busyTab ? '<span class="spinner tiny"></span>' : ''}<span class="ftab-name mono">${esc(n)}</span>${folder ? `<span class="ftab-dir">${esc(folder)}</span>` : ''}`
      + `<button class="ftab-x" data-close-tab="${i}" aria-label="Close ${esc(n)}" title="Close (Ctrl W)">×</button></div>`;
  }).join('') + '<button class="ftab-add" data-act="open" aria-label="Open another file" title="Open another file (Ctrl O)">+</button>';
  $$('[data-tab]').forEach((d) => {
    d.onclick = (e) => { if (!e.target.closest('[data-close-tab]')) activate(tabs[+d.dataset.tab]); };
    d.onauxclick = (e) => { if (e.button === 1) { e.preventDefault(); closeTab(tabs[+d.dataset.tab]); } };
    d.onkeydown = (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') { e.preventDefault(); cycleTab(e.key === 'ArrowRight' ? 1 : -1); $('.ftab.on')?.focus(); }
    };
  });
  $$('[data-close-tab]').forEach((b) => { b.onclick = (e) => { e.stopPropagation(); closeTab(tabs[+b.dataset.closeTab]); }; });
}
// Spinners on tabs follow running jobs.
setInterval(() => { if (tabs.length && !$('#work').hidden) { const want = tabs.map((t) => t.loading || [...jobs.values()].some((j) => j.tab === t)).join(); if (want !== renderTabStrip.last) { renderTabStrip.last = want; renderTabStrip(); } } }, 500);

function rememberScroll() {
  if (!S.file) return;
  S.scroll = { side: $('#side-list').scrollTop, view: $('#view').scrollTop, viewX: $('#view').scrollLeft, key: S.view + ':' + S.sel };
}

function activate(st) {
  if (!st) return;
  if (st !== S) rememberScroll();
  S = st;
  show('work');
  renderTabStrip();
  saveTabs();
  if (!st.loaded && !st.loading) loadTab(st);
  else renderWorkspace(true);
}

function cycleTab(step) {
  if (tabs.length < 2) return;
  const i = tabs.indexOf(S);
  activate(tabs[(i + step + tabs.length) % tabs.length]);
}

function closeTab(st) {
  const i = tabs.indexOf(st);
  if (i < 0) return;
  for (const [id, j] of jobs) if (j.tab === st) cancelJob(id);
  tabs.splice(i, 1);
  if (st === S) {
    if (tabs.length) { S = blank(); activate(tabs[Math.min(i, tabs.length - 1)]); }
    else { S = blank(); show('start'); renderRecent(); updateNotesStatus(); }
  } else renderTabStrip();
  saveTabs();
}

async function openFile(path) {
  if (!path) return;
  const have = tabs.find((t) => t.file === path);
  if (have) { activate(have); return; }
  const st = blank();
  st.file = path;
  tabs.push(st);
  activate(st);
}

function reloadTab() {
  const i = tabs.indexOf(S);
  if (i < 0) return;
  const st = blank();
  st.file = S.file;
  st.view = S.view;
  st.graphMode = S.graphMode;
  for (const [id, j] of jobs) if (j.tab === S) cancelJob(id);
  tabs[i] = st;
  S = blank();
  activate(st);
}

// ------------------------------------------------------------ opening a file
// Loads one tab's file. Runs while other tabs are on screen: it fills `st` and
// only draws when `st` is the tab showing.
async function loadTab(st) {
  st.loading = true;
  const path = st.file;
  const here = () => st === S && tabs.includes(st);
  if (here()) renderWorkspace();
  try {
    st.info = await runJson(['info', path], 'Identifying');
  } catch (e) {
    st.infoErr = e.message;
    st.loading = false; st.loaded = true;
    if (here()) renderWorkspace();
    return;
  }
  const notes = st.info.notes || [];
  st.dotnet = notes.some((n) => /\.NET|managed|CLR/i.test(n));
  if (st.dotnet && st.view !== 'c') st.view = 'c';
  if (here()) renderHeader();

  const [imps, strs, nts] = await Promise.all([
    runJson(['imports', path, '--limit', '100000'], 'Reading imports').catch(() => []),
    runJson(['strings', path, '--min', '5', '--limit', '50000'], 'Reading strings').catch(() => []),
    runJson(['notes', path], 'Reading your notes').catch(() => null),
  ]);
  st.imports = imps; st.strings = strs; if (nts) st.notes = nts;
  if (!st.dotnet) {
    try {
      st.functions = await runJson(['functions', path, '--limit', '1000000'], 'Finding functions');
    } catch (e) {
      st.loadErr = e.message;
    }
  }
  indexFunctions(st);
  addRecent(path, `${st.info.format} ${st.info.arch} · ${st.dotnet ? '.NET' : st.functions.length + ' functions'}`);
  const first = st.byName.get('main') || st.byName.get('WinMain') || containing(st.info.entry, st) || st.functions[0];
  st.sel = first ? first.addr : null;
  st.loading = false; st.loaded = true;
  if (here()) renderWorkspace();
  window.dispatchEvent(new CustomEvent('rekit:file-opened', { detail: { path } }));
}

// Draws the whole workspace for S: after switching tabs, or as a tab loads.
function renderWorkspace(restore) {
  renderHeader();
  updateNotesStatus();
  $('#filter').value = S.filter;
  if (S.infoErr) {
    $('#side-list').innerHTML = '';
    $('#view').innerHTML = placeholder('rekit could not read this file', esc(S.infoErr) + '<p><button class="secondary" data-act="reload">Try again</button> <button class="link" data-act="close">Close this tab</button></p>');
    wireCode();
    clearInspector();
    return;
  }
  if (!S.loaded) {
    renderTabs();
    $('#side-list').innerHTML = '<div class="more"><span class="spinner"></span>Finding functions…</div>';
    $('#view').innerHTML = '';
    $('#view-title').textContent = '';
    clearInspector();
    return;
  }
  renderSide();
  const scroll = restore ? S.scroll : null;
  if (scroll) $('#side-list').scrollTop = scroll.side;
  const f = S.functions.find((x) => x.addr === S.sel);
  if (f) { fillInspector(f); loadRelations(f); } else clearInspector();
  renderView().then(() => {
    if (scroll && scroll.key === S.view + ':' + S.sel) { $('#view').scrollTop = scroll.view; $('#view').scrollLeft = scroll.viewX; }
  });
}

function renderHeader() {
  $('#ws-name').textContent = S.file ? baseName(S.file) : '';
  $('#ws-name').title = S.file || '';
  if (S.infoErr) { $('#ws-format').textContent = 'unknown'; $('#ws-kind').textContent = 'not a program rekit reads'; $('#ws-facts').textContent = ''; return; }
  if (!S.info) { $('#ws-format').textContent = '…'; $('#ws-kind').textContent = 'analyzing'; $('#ws-facts').textContent = ''; return; }
  const notes = S.info.notes || [];
  const kind = S.dotnet ? '.NET (C#)' : (notes.find((n) => /compiler|built with|MSVC|GCC|Go |Rust|Unity|Python|VB6|UPX|packed/i.test(n)) || 'native code');
  $('#ws-format').textContent = `${S.info.format} · ${S.info.arch}`;
  $('#ws-kind').textContent = kind.length > 48 ? kind.slice(0, 46) + '…' : kind;
  $('#ws-facts').textContent = S.loaded ? `entry ${S.info.entry || '–'} · base ${S.info.image_base} · ${S.functions.length} functions · ${S.imports.length} imports` : '';
}

function clearInspector() {
  $('#in-name').value = ''; $('#in-name').dataset.orig = '';
  $('#in-comment').value = ''; $('#in-comment').dataset.orig = '';
  ['#st-blocks', '#st-insns', '#st-callers'].forEach((s) => { $(s).textContent = '–'; });
  $('#callers').innerHTML = ''; $('#callees').innerHTML = '';
}

function indexFunctions(st = S) {
  st.byName = new Map(st.functions.map((f) => [f.name, f]));
}
function containing(addr, st = S) {
  const a = addr != null ? toNum(addr) : null;
  if (a == null) return null;
  return st.functions.find((f) => { const s = toNum(f.addr); return a >= s && a < s + BigInt(Math.max(1, f.size)); }) || null;
}
function updateNotesStatus() {
  const n = Object.keys(S.notes.names || {}).length, c = Object.keys(S.notes.comments || {}).length;
  $('#status-notes').textContent = S.file && S.loaded && !S.infoErr ? `${n} names · ${c} comments saved in ${baseName(S.file)}.rekit.json` : '';
}

// ------------------------------------------------------------ navigator
function renderTabs() {
  $$('[data-side]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.side === S.side)));
  $$('[data-view]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.view === S.view)));
}

function renderSide() {
  renderTabs();
  const q = S.filter.toLowerCase();
  const box = $('#side-list');
  const cap = 3000;
  if (S.side === 'functions') {
    if (S.dotnet) { box.innerHTML = '<div class="more">.NET program: the Decompile tab shows its C#, with the original class and method names.</div>'; return; }
    if (S.loadErr) { box.innerHTML = `<div class="more bad">${esc(S.loadErr)}</div>`; return; }
    const rows = S.functions.filter((f) => !q || f.name.toLowerCase().includes(q) || f.addr.includes(q));
    box.innerHTML = rows.slice(0, cap).map((f) => {
      const auto = /^(sub_|FUN_|thunk_)/.test(f.name);
      return `<button class="fn${S.sel === f.addr ? ' sel' : ''}" data-fn="${f.addr}" title="${esc(f.name)} @ ${f.addr}"><span class="a">${shortAddr(f.addr)}</span><span class="n${auto ? ' auto' : ''}">${esc(f.name)}</span><span class="s">${f.size}</span></button>`;
    }).join('') + (rows.length > cap ? `<div class="more">${rows.length - cap} more: filter to narrow</div>` : '') + (rows.length ? '' : '<div class="more">No functions match.</div>');
    box.querySelectorAll('[data-fn]').forEach((b) => { b.onclick = () => select(b.dataset.fn); });
  } else if (S.side === 'imports') {
    const rows = S.imports.filter((i) => !q || i.name.toLowerCase().includes(q) || (i.library || '').toLowerCase().includes(q));
    box.innerHTML = rows.slice(0, cap).map((i, k) => `<button class="item" data-imp="${k}"><span class="t">${esc(i.name)}</span><span class="m">${esc(i.library || '')}</span></button>`).join('') || '<div class="more">No imports.</div>';
    box.querySelectorAll('[data-imp]').forEach((b) => { b.onclick = () => showRefs(rows[+b.dataset.imp].name, 'import'); });
  } else {
    const rows = S.strings.filter((s) => !q || s.text.toLowerCase().includes(q));
    box.innerHTML = rows.slice(0, cap).map((s, k) => `<button class="item" data-str="${k}"><span class="t str">"${esc(s.text)}"</span><span class="m">${esc(s.offset)} · ${esc(s.section || '')} · ${esc(s.encoding)}</span></button>`).join('')
      + (rows.length > cap ? `<div class="more">${rows.length - cap} more: filter to narrow</div>` : '') + (rows.length ? '' : '<div class="more">No strings match.</div>');
    box.querySelectorAll('[data-str]').forEach((b) => { b.onclick = () => showRefs(rows[+b.dataset.str].text, 'string'); });
  }
}

// ------------------------------------------------------------ selection + inspector
async function select(addr) {
  const f = S.functions.find((x) => x.addr === addr) || containing(addr);
  if (!f) { toast(`No function at ${esc(addr)}.`); return; }
  S.sel = f.addr;
  $$('.fn').forEach((b) => b.classList.toggle('sel', b.dataset.fn === f.addr));
  const el = document.querySelector(`.fn[data-fn="${f.addr}"]`);
  if (el) el.scrollIntoView({ block: 'nearest' });
  fillInspector(f);
  updateExplainButton();
  renderView();
  loadRelations(f);
}

function fillInspector(f) {
  $('#in-name').value = f.name;
  $('#in-name').dataset.orig = f.name;
  const c = (S.notes.comments || {})[f.addr] || '';
  $('#in-comment').value = c;
  $('#in-comment').dataset.orig = c;
  $('#st-blocks').textContent = f.blocks ?? '–';
  $('#st-insns').textContent = f.instructions ?? '–';
  $('#st-callers').textContent = f.callers ?? '–';
  $('#refs-title').textContent = 'CALLED FROM';
}

async function loadRelations(f) {
  const st = S, sel = f.addr;
  $('#callers').innerHTML = '<div class="more"><span class="spinner"></span></div>';
  $('#callees').innerHTML = '';
  const [refs, cg] = await cached('rel:' + f.addr, () => Promise.all([
    runJson(['xrefs', st.file, '--to', f.addr, '--limit', '500'], 'Finding callers').catch(() => []),
    runJson(['callgraph', st.file, '--at', f.addr], 'Finding calls').catch(() => []),
  ]));
  if (st !== S || st.sel !== sel) return;
  const calls = refs.filter((r) => /call/i.test(r.kind));
  $('#callers').innerHTML = calls.length
    ? calls.slice(0, 200).map((r) => `<button class="ref" data-goto="${esc(r.from)}"><span>${esc(r.function || r.from)}</span><span class="m">${esc(r.from)}</span></button>`).join('')
    : '<div class="muted small">No callers found. It may be the entry point, or reached through a pointer.</div>';
  const node = cg[0] || { calls: [], imports: [] };
  const items = [...(node.calls || []).map((n) => ({ n, fn: true })), ...(node.imports || []).map((n) => ({ n, fn: false }))];
  $('#callees').innerHTML = items.length
    ? items.map((x) => x.fn ? `<button class="ref" data-goto-name="${esc(x.n)}"><span>${esc(x.n)}</span></button>` : `<div class="ref plain"><span>${esc(x.n)}</span><span class="m">import</span></div>`).join('')
    : '<div class="muted small">Calls nothing.</div>';
  wireRefs();
}

function wireRefs() {
  $$('[data-goto]').forEach((b) => { b.onclick = () => select(b.dataset.goto); });
  $$('[data-goto-name]').forEach((b) => {
    b.onclick = () => { const f = S.byName.get(b.dataset.gotoName) || containing(b.dataset.gotoName); f ? select(f.addr) : toast(`${esc(b.dataset.gotoName)} isn't a function in this file.`); };
  });
}

async function showRefs(target, what) {
  const st = S;
  $('#refs-title').textContent = `REFERENCES TO ${what === 'string' ? 'STRING' : target.toUpperCase()}`;
  $('#callers').innerHTML = '<div class="more"><span class="spinner"></span></div>';
  $('#callees').innerHTML = '';
  const refs = await runJson(['xrefs', st.file, '--to', target, '--limit', '500'], 'Finding references').catch((e) => ({ err: e.message }));
  if (st !== S) return;
  if (refs.err) { $('#callers').innerHTML = `<div class="muted small">${esc(refs.err)}</div>`; return; }
  $('#callers').innerHTML = refs.length
    ? refs.map((r) => `<button class="ref" data-goto="${esc(r.from)}"><span>${esc(r.function || '?')}</span><span class="m">${esc(r.from)}</span></button>`).join('')
    : '<div class="muted small">Nothing in the code refers to it directly.</div>';
  wireRefs();
}

async function saveNames() {
  const st = S;
  const f = st.functions.find((x) => x.addr === st.sel);
  if (!f) return;
  const name = $('#in-name').value.trim(), comment = $('#in-comment').value;
  let changed = false;
  if (name && name !== $('#in-name').dataset.orig) {
    const r = await run(['rename', st.file, f.addr, name], 'Renaming');
    if (!r.ok) { toast(esc(errorOf(r))); return; }
    changed = true;
  }
  if (comment !== $('#in-comment').dataset.orig) {
    const r = await run(['comment', st.file, f.addr, comment], 'Saving comment');
    if (!r.ok) { toast(esc(errorOf(r))); return; }
    changed = true;
  }
  if (!changed) return;
  await refreshNotes(f.addr, st);
  toast('Saved. Every view, decompile and export now uses it.');
}

// ------------------------------------------------------------ center views
function placeholder(title, body) {
  return `<div class="placeholder"><h3>${title}</h3><div>${body}</div></div>`;
}
function loading(text) {
  return `<div class="placeholder"><span class="spinner"></span>${esc(text)}</div>`;
}
// A loading message for a streamed run: shows its latest progress line and a Cancel button.
function loadingJob(text, key) {
  return `<div class="placeholder"><span class="spinner"></span>${esc(text)}<div class="mono small load-progress" data-key="${esc(key)}"></div><p><button class="secondary" data-act="cancel-tab">Cancel</button></p></div>`;
}
const progressTo = (key) => (text) => { const el = document.querySelector(`.load-progress[data-key="${CSS.escape(key)}"]`); if (el) el.textContent = text; };

// Per tab. A cancelled run isn't kept, so the next look runs it again.
async function cached(key, make) {
  const st = S;
  if (!st.cache.has(key)) {
    st.cache.set(key, make().catch((e) => {
      if (e.cancelled) st.cache.delete(key);
      return { __err: e.message, __cancelled: !!e.cancelled };
    }));
  }
  return st.cache.get(key);
}
const cancelledHtml = (what) => placeholder(`${what} cancelled`, `<p><button class="primary" data-act="rerun-view">Run it again</button></p>`);

async function renderView() {
  renderTabs();
  store.set('view', S.view);
  const f = S.functions.find((x) => x.addr === S.sel);
  const view = $('#view');
  view.classList.toggle('view-graph', S.view === 'cfg' && !!f);
  $('#view-title').textContent = f ? `${f.name} · ${f.addr} · ${f.size} bytes` : (S.dotnet ? 'whole assembly' : '');
  const token = (renderView.token = (renderView.token || 0) + 1);
  const still = () => token === renderView.token;

  if (S.view === 'c') {
    if (S.dotnet) {
      view.innerHTML = loadingJob('Decompiling the assembly with ILSpy…', 'c:all');
      wireCode();
      const r = await cached('c:all', () => runJson(['decompile', S.file, '--with', 'ilspy', ...toolArgs()], 'Decompiling (ILSpy)', { stream: true, onLine: progressTo('c:all') }));
      if (!still()) return;
      view.innerHTML = r.__cancelled ? cancelledHtml('Decompile') : r.__err ? decompileError(r.__err, true) : codeHtml(r.code || '', 'cs');
      wireCode();
      return;
    }
    if (!f) { view.innerHTML = placeholder('Pick a function', 'Choose one on the left, or type an address or name in Go to (Ctrl K).'); return; }
    const key = 'c:' + f.addr;
    view.innerHTML = loadingJob(usesGhidra()
      ? `Decompiling ${f.name} with Ghidra… The first time for a file, Ghidra analyzes the whole program, which can take a few minutes. After that it takes seconds. The log below shows how it's going.`
      : `Decompiling ${f.name}…`, key);
    wireCode();
    const r = await cached(key, () => runJson(['decompile', S.file, '--at', f.addr, ...nativeArgs()], `Decompiling ${f.name}`, { stream: true, onLine: progressTo(key) }));
    if (!still()) return;
    const item = Array.isArray(r) ? r[0] : null;
    view.innerHTML = r.__cancelled ? cancelledHtml('Decompile') : r.__err ? decompileError(r.__err, false) : item?.code ? codeHtml(item.code, 'c') : decompileError(item?.error || 'Ghidra returned nothing for this function.', false);
    wireCode();
    return;
  }
  if (!f) { view.innerHTML = placeholder(S.dotnet ? 'Not for .NET' : 'Pick a function', S.dotnet ? '.NET programs are bytecode: use Decompile for their C#.' : 'Choose one on the left.'); return; }

  if (S.view === 'cfg') { await renderGraph(view, f, still); return; }
  if (S.view === 'asm') {
    view.innerHTML = loading('Disassembling…');
    const lines = await cached('asm:' + f.addr, () => runJson(['disasm', S.file, '--at', f.addr, '--until-ret', '--count', '20000'], 'Disassembling'));
    if (!still()) return;
    if (lines.__err) { view.innerHTML = placeholder('Could not disassemble', esc(lines.__err)); return; }
    view.innerHTML = asmHtml(lines);
    wireCode();
    return;
  }
  // hex
  view.innerHTML = loading('Reading bytes…');
  const len = Math.min(Math.max(f.size || 256, 256), 16384);
  const r = await cached('hex:' + f.addr, () => runJson(['hexdump', S.file, '--addr', f.addr, '--len', String(len)], 'Reading bytes'));
  if (!still()) return;
  view.innerHTML = r.__err ? placeholder('Could not read bytes', esc(r.__err)) : hexHtml(r.hex || '', toNum(f.addr), r.offset);
}

// ------------------------------------------------------------ graph view
// Two graphs: the selected function's basic blocks, or the call graph around it.
const GRAPH_MAX_BLOCKS = 1200;
const CALLS_MAX_NODES = 160;
let graph = null; // the mounted graph (graph.js)

async function renderGraph(view, f, still) {
  const mode = S.graphMode === 'calls' ? 'calls' : 'blocks';
  const st = S;
  view.innerHTML = loading(mode === 'calls' ? 'Reading the call graph…' : 'Building the graph…');
  let spec, info;
  if (mode === 'calls') {
    const cg = await cached('cg:all', () => runJson(['callgraph', st.file, '--limit', '1000000'], 'Reading the call graph'));
    if (!still()) return;
    if (cg.__err) { view.innerHTML = graphBar(mode, '') + placeholder('Could not read the call graph', esc(cg.__err)); wireGraphBar(); return; }
    ({ spec, info } = callGraphSpec(cg, f));
  } else {
    // The disassembly and block list come from separate runs; both are cached.
    const [lines, cfg] = await Promise.all([
      cached('asm:' + f.addr, () => runJson(['disasm', st.file, '--at', f.addr, '--until-ret', '--count', '20000'], 'Disassembling')),
      cached('cfg:' + f.addr, () => runJson(['cfg', st.file, '--at', f.addr], 'Building the graph')),
    ]);
    if (!still()) return;
    const err = cfg.__err || (lines.__err && !Array.isArray(lines) ? lines.__err : null);
    if (err) { view.innerHTML = graphBar(mode, '') + placeholder('Could not build the graph', esc(err)); wireGraphBar(); return; }
    ({ spec, info } = blockGraphSpec(cfg, Array.isArray(lines) ? lines : [], f));
  }
  if (!spec) { view.innerHTML = graphBar(mode, '') + placeholder(info.title, info.body); wireGraphBar(); wireCode(); return; }
  view.innerHTML = graphBar(mode, info) + '<div class="gwrap"></div>';
  graph = RekitGraph.mount(view.querySelector('.gwrap'), {
    ...spec,
    onZoom: (s) => { const z = view.querySelector('#g-zoom'); if (z) z.textContent = Math.round(s * 100) + '%'; },
  });
  wireGraphBar();
  wireCode();
}

function graphBar(mode, info) {
  const seg = (m, label, key) => `<button role="radio" aria-checked="${mode === m}" data-gmode="${m}" title="${label} (${key})">${label}</button>`;
  const calls = mode === 'calls'
    ? `<label class="gopt">Calls <select id="g-depth" class="select tiny">${[1, 2, 3, 4].map((d) => `<option value="${d}"${(S.cgDepth || 2) === d ? ' selected' : ''}>${d} deep</option>`).join('')}</select></label>`
      + `<label class="gopt"><input type="checkbox" id="g-imports"${S.cgImports ? ' checked' : ''}> Imports</label>`
    : '';
  return `<div class="gbar"><div class="seg" role="radiogroup" aria-label="Graph">${seg('blocks', 'Blocks', 'B')}${seg('calls', 'Calls', 'C')}</div>${calls}`
    + `<span class="muted small ginfo" title="${info?.text ? esc(info.text) : ''}">${info?.text ? esc(info.text) : ''}</span>`
    + (info ? `<span class="muted small legend">${mode === 'blocks' ? '<i class="lg taken"></i>taken <i class="lg fall"></i>not taken <i class="lg jump"></i>jump <i class="lg back"></i>loop' : '<i class="lg call"></i>calls <i class="lg back"></i>recursion'}</span>` : '')
    + `<button class="icon-btn sm" data-g="out" aria-label="Zoom out" title="Zoom out (−)">−</button><button class="link mono small" data-g="100" id="g-zoom" title="Actual size">100%</button><button class="icon-btn sm" data-g="in" aria-label="Zoom in" title="Zoom in (+)">+</button><button class="secondary sm" data-g="fit" title="Fit to window (0)">Fit</button></div>`;
}
function wireGraphBar() {
  const view = $('#view');
  view.querySelectorAll('[data-gmode]').forEach((b) => { b.onclick = () => setGraphMode(b.dataset.gmode); });
  view.querySelectorAll('[data-g]').forEach((b) => {
    b.onclick = () => { if (!graph) return; const g = b.dataset.g; g === 'fit' ? graph.fit() : g === '100' ? graph.zoom100() : graph.zoomBy(g === 'in' ? 1.25 : 0.8); };
  });
  const d = view.querySelector('#g-depth');
  if (d) d.onchange = () => { S.cgDepth = +d.value; renderView(); };
  const i = view.querySelector('#g-imports');
  if (i) i.onchange = () => { S.cgImports = i.checked; renderView(); };
}
function setGraphMode(m) {
  S.graphMode = m;
  store.set('graphMode', m);
  if (S.view !== 'cfg') S.view = 'cfg';
  renderView();
}

function blockGraphSpec(cfg, lines, f) {
  const blocks = cfg.blocks || [];
  if (!blocks.length) return { info: { title: 'No blocks', body: 'rekit found no basic blocks for this function.' } };
  if (blocks.length > GRAPH_MAX_BLOCKS) return { info: { title: 'Too big to draw', body: `${blocks.length} blocks. Use Disassembly for this one.` } };
  const id = (a) => a.replace(/^0x/, '');
  const starts = new Set(blocks.map((b) => b.start));
  // Assign each instruction to its block (both lists are in address order).
  const sorted = lines.map((l) => ({ l, a: toNum(l.addr) })).filter((x) => x.a != null);
  const inBlock = (b) => { const s = toNum(b.start), e = toNum(b.end); return sorted.filter((x) => x.a >= s && x.a < e).map((x) => x.l); };
  const exitText = { return: 'returns', leave: 'leaves', switch: 'switch', branch: '', jump: '', fallthrough: '' };
  const nodes = blocks.map((b, k) => ({
    id: b.start, domId: id(b.start), order: k, b, lines: inBlock(b),
    cls: [k === 0 ? 'entry' : '', b.exit === 'return' ? 'ret' : '', b.exit === 'leave' ? 'leave' : ''].join(' '),
  }));
  const edges = [];
  blocks.forEach((b) => (b.succs || []).forEach((s, i) => {
    if (!starts.has(s)) return;
    const kind = b.exit === 'branch' ? (i === 0 ? 'taken' : 'fall') : b.exit === 'switch' ? 'case' : 'jump';
    edges.push({ from: b.start, to: s, kind, title: `${b.start} → ${s}${kind === 'taken' ? ' (branch taken)' : kind === 'fall' ? ' (not taken)' : ''}` });
  }));
  const html = (n) => {
    const b = n.b;
    const head = `<div class="gn-h"><span>${esc(shortAddr(b.start))}${n.order === 0 ? ' · entry' : ''}</span><span class="x">${exitText[b.exit] || ''}</span></div>`;
    const body = n.lines.length
      ? n.lines.map((l) => {
        const sp = l.text.indexOf(' ');
        const mn = sp < 0 ? l.text : l.text.slice(0, sp), ops = sp < 0 ? '' : l.text.slice(sp + 1);
        const cm = l.comment ? (S.byName.has(l.comment) ? ` <span class="cm">; <span class="k-fn" data-goto-name="${esc(l.comment)}">${esc(l.comment)}</span></span>` : ` <span class="cm">; ${esc(l.comment)}</span>`) : '';
        return `<div class="gl"><span class="ga">${esc(shortAddr(l.addr))}</span><span class="mn ${mnClass(mn)}">${esc(mn)}</span> ${esc(ops)}${cm}</div>`;
      }).join('')
      : `<div class="gl muted">${b.instructions} instructions</div>`;
    return head + body;
  };
  return {
    spec: { nodes, edges, html, root: blocks[0].start, label: `Flow graph of ${f.name}` },
    info: { text: `${blocks.length} blocks · ${edges.length} edges · click a block to light up its edges` },
  };
}

function callGraphSpec(cg, f) {
  const byName = new Map(cg.map((n) => [n.function, n]));
  const byAddr = new Map(cg.map((n) => [n.addr, n]));
  const callers = new Map();
  cg.forEach((n) => (n.calls || []).forEach((c) => { if (!callers.has(c)) callers.set(c, []); callers.get(c).push(n.function); }));
  const center = byAddr.get(f.addr)?.function || f.name;
  const depth = S.cgDepth || 2;
  const nodes = new Map(); // name -> {level, kind}
  let hidden = 0;
  const add = (name, level, kind) => {
    if (nodes.has(name)) return true;
    if (nodes.size >= CALLS_MAX_NODES) { hidden++; return false; }
    nodes.set(name, { level, kind });
    return true;
  };
  add(center, 0, 'center');
  (callers.get(center) || []).forEach((c) => add(c, -1, 'caller'));
  let frontier = [center];
  for (let d = 1; d <= depth && frontier.length; d++) {
    const next = [];
    for (const n of frontier) for (const c of byName.get(n)?.calls || []) if (!nodes.has(c) && add(c, d, 'callee')) next.push(c);
    frontier = next;
  }
  // Edges one level down only (callers into the center, calls out of each level),
  // so the picture reads as a tree. Other links show as "N callers" on the box.
  const edges = [];
  for (const [name, n] of nodes) {
    for (const c of byName.get(name)?.calls || []) {
      const m = nodes.get(c);
      if (!m) continue;
      if (m.level === n.level + 1 || (c === name && n.kind === 'center')) edges.push({ from: name, to: c, kind: 'call', title: `${name} calls ${c}` });
    }
  }
  if (S.cgImports) {
    for (const [name, n] of [...nodes]) {
      if (n.kind === 'caller' || n.level >= depth || n.kind === 'import') continue;
      for (const imp of byName.get(name)?.imports || []) {
        const key = 'import:' + imp;
        if (add(key, n.level + 1, 'import')) edges.push({ from: name, to: key, kind: 'import' });
      }
    }
  }
  const fnOf = (name) => S.byName.get(name) || (byName.get(name) ? S.functions.find((x) => x.addr === byName.get(name).addr) : null);
  const list = [...nodes.entries()];
  const domId = (s) => s.replace(/[^A-Za-z0-9_-]/g, (c) => '_' + c.charCodeAt(0).toString(16));
  const specNodes = list.map(([name, n], i) => ({ id: name, domId: domId(name), order: i, kind: n.kind, rank: n.level + 1, cls: 'cg cg-' + n.kind }));
  const html = (n) => {
    if (n.kind === 'import') return `<div class="cg-n">${esc(n.id.slice(7))}</div><div class="cg-a">import</div>`;
    const fn = fnOf(n.id);
    const nCallers = (callers.get(n.id) || []).length;
    return `<div class="cg-n">${esc(n.id)}</div><div class="cg-a">${fn ? esc(shortAddr(fn.addr)) + ' · ' + fn.size + ' B' : 'not in the list'}${nCallers > 1 ? ` · ${nCallers} callers` : ''}</div>`;
  };
  const onNode = (name) => {
    if (name.startsWith('import:')) { showRefs(name.slice(7), 'import'); return; }
    if (name === center) return;
    const fn = fnOf(name);
    if (fn) select(fn.addr);
    else toast(`${esc(name)} isn't a function rekit found in this file.`);
  };
  const nCallees = list.filter(([, n]) => n.kind === 'callee').length;
  return {
    spec: { nodes: specNodes, edges, html, root: center, onNode, label: `Call graph around ${center}` },
    info: { text: `${plural((callers.get(center) || []).length, 'caller')} · ${plural(nCallees, 'function')} called${hidden ? ` · ${hidden} more not shown: lower the depth` : ''} · click a box to go there` },
  };
}

function decompileError(msg, dotnet) {
  const missing = /not found|install|GHIDRA_INSTALL_DIR|ilspycmd/i.test(msg);
  const how = dotnet
    ? 'Install ILSpy\'s command-line tool once: <code>dotnet tool install --global ilspycmd</code> (needs the .NET SDK).'
    : 'rekit has a built-in decompiler for x86 and x64 programs; if it\'s missing, reinstall rekit. Ghidra (free from <code>github.com/NationalSecurityAgency/ghidra/releases</code>, needs a 64-bit JDK 25) handles other processors: unzip it, then set its folder in Settings.';
  return placeholder(missing ? (dotnet ? 'ILSpy is needed for C#' : 'No decompiler available') : 'Decompile failed',
    `<p>${esc(msg)}</p>${missing ? `<p>${how}</p><p><button class="primary" data-act="settings">Open Settings</button></p>` : ''}<p class="small">Disassembly and Graph work without it.</p>`);
}

const KW = new Set('if else while for do return break continue switch case default goto sizeof typedef struct union enum static const volatile extern register using namespace class public private protected internal virtual override new this base null true false void var foreach in is as try catch finally throw'.split(' '));
const TY = /^(undefined\d*|u?int\d*|u?long(long)?|u?short|u?char|byte|bool|float\d*|double|code|word|dword|qword|size_t|string|object|int|char|long|short|unsigned|signed|BOOL|DWORD|HANDLE|LPCSTR|LPSTR|UINT)$/;
function hilite(line) {
  let out = '', i = 0;
  const re = /(\/\/.*$|\/\*.*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b0x[0-9a-fA-F]+\b|\b\d+\b)|([A-Za-z_][A-Za-z0-9_:]*)/g;
  let m;
  while ((m = re.exec(line))) {
    out += esc(line.slice(i, m.index));
    const [tok] = m;
    if (m[1]) out += `<span class="k-cm">${esc(tok)}</span>`;
    else if (m[2]) out += `<span class="k-str">${esc(tok)}</span>`;
    else if (m[3]) out += `<span class="k-num">${esc(tok)}</span>`;
    else if (KW.has(tok)) out += `<span class="k-kw">${esc(tok)}</span>`;
    else if (TY.test(tok)) out += `<span class="k-ty">${esc(tok)}</span>`;
    else if (S.byName.has(tok) && S.byName.get(tok).addr !== S.sel) out += `<span class="k-fn" data-goto-name="${esc(tok)}">${esc(tok)}</span>`;
    else out += esc(tok);
    i = m.index + tok.length;
  }
  return out + esc(line.slice(i));
}
function codeHtml(code, lang) {
  const lines = code.replace(/\s+$/, '').split('\n');
  const cap = 20000;
  return `<div class="code" data-lang="${lang}">${lines.slice(0, cap).map((l, i) => `<div class="ln c-ln"><span class="no">${i + 1}</span><span class="tx">${hilite(l)}</span></div>`).join('')}</div>`
    + (lines.length > cap ? `<p class="placeholder">Showing the first ${cap} of ${lines.length} lines. Export source for the whole thing.</p>` : '');
}
function mnClass(m) {
  if (m.startsWith('call')) return 'mn-call';
  if (m === 'ret' || m === 'retn' || m === 'iret') return 'mn-ret';
  if (m.startsWith('j') || m.startsWith('loop')) return 'mn-jmp';
  if (m === 'push' || m === 'pop') return 'mn-stack';
  return '';
}
function asmLine(l) {
  const sp = l.text.indexOf(' ');
  const mn = sp < 0 ? l.text : l.text.slice(0, sp), ops = sp < 0 ? '' : l.text.slice(sp + 1);
  const bytes = (l.bytes || '').match(/../g)?.join(' ') || '';
  const cm = l.comment ? (S.byName.has(l.comment) ? `  ; <span class="k-fn" data-goto-name="${esc(l.comment)}">${esc(l.comment)}</span>` : `  ; ${esc(l.comment)}`) : '';
  const note = l.note ? `  <span class="muted">// ${esc(l.note)}</span>` : '';
  return `<div class="ln asm-ln"><span class="ad">${l.addr}</span><span class="by">${bytes}</span><span class="mn ${mnClass(mn)}">${esc(mn)}</span><span class="op">${esc(ops)}<span class="cm">${cm}</span>${note}</span></div>`;
}
function asmHtml(lines) {
  if (!lines.length) return placeholder('No instructions', 'rekit could not decode code here.');
  return `<div class="code">${lines.map((l) => (l.label ? `<div class="asm-label">${esc(l.label)}:</div>` : '') + asmLine(l)).join('')}</div>`;
}
function hexHtml(hex, base, offset) {
  const bytes = hex.match(/../g) || [];
  let out = '<div class="code">';
  for (let i = 0; i < bytes.length; i += 16) {
    const row = bytes.slice(i, i + 16);
    const asc = row.map((b) => { const c = parseInt(b, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : '.'; }).join('');
    const addr = base != null ? '0x' + (base + BigInt(i)).toString(16) : '+' + i.toString(16);
    out += `<div class="ln hex-ln"><span class="ad muted">${addr}</span><span class="by">${row.join(' ').padEnd(47, ' ')}</span><span class="as">${esc(asc)}</span></div>`;
  }
  return out + `</div><p class="placeholder small">File offset ${esc(offset)}.</p>`;
}
function wireCode() {
  $('#view').querySelectorAll('[data-goto-name]').forEach((s) => {
    s.onclick = () => { const f = S.byName.get(s.dataset.gotoName); if (f) select(f.addr); };
  });
  $('#view').querySelectorAll('[data-act]').forEach((b) => { b.onclick = () => act(b.dataset.act); });
}

// ------------------------------------------------------------ explain (AI)
// Sends what the window shows for the selected function to Claude (src/ai.rs,
// with the key from Settings) and offers its name and comments to apply.
const X = { busy: false, sel: null, result: null };

function updateExplainButton() {
  const b = $('#ai-explain');
  b.disabled = X.busy || !S.sel || S.dotnet;
  $('#ai-hint').textContent = S.dotnet ? 'Explain works on native functions; .NET keeps its original names.'
    : 'Suggests a name and comments. Nothing changes until you apply them.';
}

async function gatherContext(f) {
  const [dec, lines, refs, cg] = await Promise.all([
    cached('c:' + f.addr, () => runJson(['decompile', S.file, '--at', f.addr, ...nativeArgs()], 'Decompiling')),
    cached('asm:' + f.addr, () => runJson(['disasm', S.file, '--at', f.addr, '--until-ret', '--count', '20000'], 'Disassembling')),
    runJson(['xrefs', S.file, '--to', f.addr, '--limit', '200'], 'Finding callers').catch(() => []),
    runJson(['callgraph', S.file, '--at', f.addr], 'Finding calls').catch(() => []),
  ]);
  const item = Array.isArray(dec) ? dec[0] : null;
  const asm = Array.isArray(lines) ? lines.map((l) => `${l.addr}  ${l.text}${l.comment ? '  ; ' + l.comment : ''}${l.note ? '  // ' + l.note : ''}`) : [];
  if (!asm.length && !item?.code) throw new Error('rekit could not disassemble or decompile this function, so there is nothing to explain.');
  const node = cg[0] || {};
  return {
    file: S.file, format: S.info?.format || '', arch: S.info?.arch || '', build_hints: S.info?.notes || [],
    name: f.name, addr: f.addr, size: f.size || 0, c: item?.code || '', asm,
    callers: [...new Set(refs.filter((r) => /call/i.test(r.kind)).map((r) => r.function || r.from))],
    callees: [...(node.calls || []), ...(node.imports || [])],
    comment: (S.notes.comments || {})[f.addr] || '',
  };
}

async function explain() {
  const f = S.functions.find((x) => x.addr === S.sel);
  if (!f || X.busy) return;
  let key;
  try { key = await invoke('ai_key_status'); } catch { key = { source: 'none' }; }
  if (key.source === 'none') {
    toast('Explain needs your Anthropic API key first.', { label: 'Open Settings', run: () => act('settings') });
    return;
  }
  X.busy = true; X.sel = f.addr; X.result = null;
  updateExplainButton();
  $('#ex-title').textContent = `Explain ${f.name}`;
  $('#ex-conf').hidden = true;
  $('#ex-body').innerHTML = loading(`Asking ${modelLabel(settings.aiModel)}… this usually takes 10 to 60 seconds.`);
  $('#ex-foot').textContent = '';
  $('#ex-apply').disabled = true;
  $('#explain').hidden = false;
  const t0 = performance.now();
  busy(+1, 'Asking Claude');
  try {
    const context = await gatherContext(f);
    const r = await invoke('ai_explain', { context, options: { model: settings.aiModel, effort: settings.aiEffort } });
    const secs = ((performance.now() - t0) / 1000).toFixed(0);
    log(['explain', f.name], true, `ok, ${secs} s, ${r.input_tokens + r.output_tokens} tokens`);
    if (X.sel !== f.addr) return;
    X.result = r;
    renderExplain(f, r, secs);
  } catch (e) {
    const msg = String(e?.message || e);
    log(['explain', f.name], false, msg);
    $('#ex-body').innerHTML = placeholder('Explain didn’t work', `<p>${esc(msg)}</p>${/Settings/.test(msg) ? '<p><button class="primary" data-act="settings">Open Settings</button></p>' : ''}`);
  } finally {
    X.busy = false;
    busy(-1);
    updateExplainButton();
  }
}

const modelLabel = (m) => ({ 'claude-opus-5-5': 'Claude Opus 5.5', 'claude-sonnet-5-5': 'Claude Sonnet 5.5', 'claude-haiku-5-5': 'Claude Haiku 5.5', 'claude-fable-5-2': 'Claude Fable 5.2' }[m] || m || 'Claude');
// rekit's own rule for names (project::valid_name), checked here so a bad suggestion is unticked.
const validName = (n) => n.length <= 200 && /^[A-Za-z_][A-Za-z0-9_.$@:<>~]*$/.test(n) && !/^sub_/.test(n);

function renderExplain(f, r, secs) {
  const oldComment = (S.notes.comments || {})[f.addr] || '';
  const nameNew = r.name && r.name !== f.name;
  const lineOf = (a) => (S.cache.get('asm:' + f.addr) || Promise.resolve([]));
  $('#ex-conf').textContent = `${r.confidence || '?'} confidence`;
  $('#ex-conf').hidden = !r.confidence;
  const picks = [];
  if (nameNew) {
    picks.push(`<label class="ex-pick"><input type="checkbox" data-pick="name" ${validName(r.name) ? 'checked' : ''}><span class="what"><b>Rename</b><input class="mono" id="ex-name" value="${esc(r.name)}" spellcheck="false"><span class="why">${esc(r.name_reason)}${validName(r.name) ? '' : ' (not a name rekit accepts: edit it first)'}</span></span></label>`);
  }
  if (r.function_comment) {
    picks.push(`<label class="ex-pick"><input type="checkbox" data-pick="fcomment" ${oldComment ? '' : 'checked'}><span class="what"><b>Function comment</b><textarea id="ex-fcomment" rows="2">${esc(r.function_comment)}</textarea>${oldComment ? `<span class="was">Replaces your comment: “${esc(oldComment)}”</span>` : ''}</span></label>`);
  }
  (r.comments || []).forEach((c, i) => {
    const had = (S.notes.comments || {})[c.address];
    picks.push(`<label class="ex-pick"><input type="checkbox" data-pick="line" data-i="${i}" ${had ? '' : 'checked'}><span class="what"><span class="mono small muted" data-line="${esc(c.address)}">${esc(c.address)}</span><input data-line-text="${i}" value="${esc(c.text)}">${had ? `<span class="was">Replaces: “${esc(had)}”</span>` : ''}</span></label>`);
  });
  $('#ex-body').innerHTML = `<p class="ex-summary">${esc(r.summary)}</p>`
    + (picks.length ? `<h2 class="label">SUGGESTIONS</h2><div class="ex-list">${picks.join('')}</div>` : '<p class="muted">No name or comment suggestions for this one.</p>');
  // Show each commented instruction next to its address.
  lineOf().then((lines) => {
    if (!Array.isArray(lines)) return;
    $$('[data-line]').forEach((el) => {
      const l = lines.find((x) => toNum(x.addr) === toNum(el.dataset.line));
      if (l) el.textContent = `${el.dataset.line}  ${l.text}`;
    });
  });
  $('#ex-foot').textContent = `${modelLabel(r.model)} · ${secs} s · ${r.input_tokens.toLocaleString()} in / ${r.output_tokens.toLocaleString()} out tokens`;
  const sync = () => { $('#ex-apply').disabled = !$$('[data-pick]').some((c) => c.checked); };
  $$('[data-pick]').forEach((c) => { c.onchange = sync; });
  sync();
}

async function applyExplain() {
  const st = S;
  const f = st.functions.find((x) => x.addr === X.sel);
  if (!f || !X.result) return;
  const picked = (k) => $$(`[data-pick="${k}"]`).filter((c) => c.checked);
  const steps = [];
  if (picked('name').length) {
    const n = $('#ex-name').value.trim();
    if (!validName(n)) { toast(`“${esc(n)}” isn't a name rekit accepts: letters, digits and _, not starting with a digit or sub_.`); return; }
    if (n !== f.name) steps.push(['rename', st.file, f.addr, n]);
  }
  if (picked('fcomment').length) steps.push(['comment', st.file, f.addr, $('#ex-fcomment').value.trim()]);
  for (const c of picked('line')) {
    const i = +c.dataset.i;
    const text = $(`[data-line-text="${i}"]`).value.trim();
    if (text) steps.push(['comment', st.file, X.result.comments[i].address, text]);
  }
  $('#ex-apply').disabled = true;
  let done = 0;
  for (const args of steps) {
    const r = await run(args, args[0] === 'rename' ? 'Renaming' : 'Saving comment');
    if (!r.ok) { toast(`${done ? `Applied ${done}, then: ` : ''}${esc(errorOf(r))}`); break; }
    done++;
  }
  $('#explain').hidden = true;
  await refreshNotes(f.addr, st);
  if (done === steps.length) toast(`Applied ${done} change${done === 1 ? '' : 's'}. Every view, decompile and export now uses them.`);
}

// After a rename or comment: reload names and comments, redraw.
async function refreshNotes(addr, st = S) {
  const [fns, nts] = await Promise.all([runJson(['functions', st.file, '--limit', '1000000'], 'Updating').catch(() => null), runJson(['notes', st.file]).catch(() => null)]);
  if (fns) { st.functions = fns; indexFunctions(st); }
  if (nts) st.notes = nts;
  st.cache.clear();
  if (st !== S) return;
  updateNotesStatus();
  renderSide();
  select(addr);
}

// ------------------------------------------------------------ go to
function goTo(q) {
  q = q.trim();
  if (!q || !S.file) return;
  if (/^(0x)?[0-9a-f]+$/i.test(q)) {
    const f = containing(q.startsWith('0x') ? q : '0x' + q);
    if (f) { select(f.addr); return; }
  }
  const f = S.byName.get(q) || S.functions.find((x) => x.name.toLowerCase() === q.toLowerCase()) || S.functions.find((x) => x.name.toLowerCase().includes(q.toLowerCase()));
  if (f) { select(f.addr); return; }
  const s = S.strings.find((x) => x.text.toLowerCase().includes(q.toLowerCase()));
  if (s) { S.side = 'strings'; S.filter = q; $('#filter').value = q; renderSide(); showRefs(s.text, 'string'); return; }
  toast(`Nothing called "${esc(q)}" here.`);
}

// ------------------------------------------------------------ export
async function exportSource() {
  const st = S;
  if (!st.file || !T) return;
  const dir = await T.dialog.open({ directory: true, title: 'Where should the source project go?' });
  if (!dir) return;
  const out = dir.replace(/[\\/]$/, '') + sep + stemOf(st.file) + '-src';
  toast('Exporting… this decompiles every function, so it can take a while. The log shows how it\'s going, and Cancel stops it.');
  showLog();
  const r = await run(['export', st.file, '--out', out, '--json', ...(st.dotnet ? toolArgs() : nativeArgs())], `Exporting ${baseName(st.file)}`, { stream: true, tab: st });
  if (r.cancelled) { toast('Export cancelled. The folder may hold a partial project.'); return; }
  if (!r.ok) { toast(esc(errorOf(r))); return; }
  let j = {}; try { j = JSON.parse(r.stdout); } catch { /* text output */ }
  const line = j.language === 'csharp' ? 'C# project written.' : `${j.functions ?? '?'} functions exported${j.compile != null ? `, ${j.compile} compile` : ''}.`;
  toast(`${esc(line)} See BUILD_REPORT.md.`, { label: 'Open folder', run: () => invoke('open_folder', { path: out }) });
}

// ------------------------------------------------------------ recover source
// Drop a program, see what it is and how close its source can come back, then
// `rekit recover` writes the source to a folder (FILE-source next to it by default).
const R = { file: null, det: null, out: null, running: false };
const FIDELITY = {
  original: ['Original source', 'ok'],
  'near-original': ['Near-original source', 'ok'],
  reconstruction: ['Reconstructed, not the original', 'warn'],
  none: ['No source', 'bad'],
};

async function startRecover(path) {
  if (!path) return;
  R.file = path; R.det = null; R.out = null;
  $('#recover').hidden = false;
  $('#rec-kind').textContent = '…';
  $('#rec-open').hidden = true;
  $('#rec-where').hidden = false;
  $('#rec-run').hidden = false;
  $('#rec-run').disabled = true;
  $('#rec-foot').textContent = '';
  $('#rec-body').innerHTML = `<div class="more"><span class="spinner"></span>Looking at ${esc(baseName(path))}…</div>`;
  try {
    R.det = await runJson(['recover', path, '--detect', ...toolArgs()], 'Identifying');
  } catch (e) {
    $('#rec-body').innerHTML = placeholder('rekit could not read this file', esc(e.message));
    $('#rec-kind').textContent = 'unknown';
    return;
  }
  renderRecoverPlan();
}

function fidelityHtml(key, explain) {
  const [label, cls] = FIDELITY[key] || [key, ''];
  return `<div class="fidelity"><b class="${cls}">${esc(label)}</b><span class="muted small">${esc(explain)}</span></div>`;
}

function renderRecoverPlan() {
  const d = R.det;
  $('#rec-kind').textContent = d.language || 'unknown';
  const needs = (d.needs || []).map((n) => `<span class="small">${n.found ? '<span class="ok">✓</span>' : '<span class="warn">✗</span>'} ${esc(n.tool)}${n.found ? '' : ' <span class="warn">not installed</span>'}</span>`).join('');
  const notes = (d.notes || []).map((n) => `<li>${esc(n)}</li>`).join('');
  const missing = (d.needs || []).some((n) => !n.found);
  const where = R.out ? esc(R.out) : `${esc(stemOf(R.file))}-source, next to the file`;
  $('#rec-body').innerHTML = `
    <div><span class="mono strong">${esc(baseName(R.file))}</span><div class="muted small">${esc(d.what)}</div></div>
    ${fidelityHtml(d.fidelity, d.explain)}
    ${needs ? `<div class="needs"><h2 class="label">NEEDS</h2>${needs}</div>` : ''}
    ${missing ? '<p class="small warn">rekit still pulls out everything it can without the missing tool, and RECOVERY.md says how to add it.</p>' : ''}
    ${notes ? `<ul class="small muted">${notes}</ul>` : ''}
    <p class="small muted">Writes to <span class="mono">${where}</span>.</p>`;
  const can = d.kind !== 'unknown' && d.kind !== 'unity-il2cpp';
  $('#rec-run').disabled = !can;
  $('#rec-foot').textContent = can ? '' : 'Nothing to recover from this file.';
}

async function runRecover() {
  if (!R.file || !R.det || R.running) return;
  R.running = true;
  $('#rec-run').disabled = true;
  $('#rec-where').hidden = true;
  const slow = R.det.kind === 'native' ? ' Native code decompiles every function, so this can take a while.' : '';
  $('#rec-body').insertAdjacentHTML('beforeend', `<div class="more" id="rec-spin"><span class="spinner"></span>Recovering…${esc(slow)}</div>`);
  const args = ['recover', R.file, '--json', ...(R.det.kind === 'native' ? nativeArgs() : toolArgs())];
  if (R.out) args.push('--out', R.out);
  const r = await run(args, 'Recovering source');
  R.running = false;
  $('#rec-spin')?.remove();
  if (!r.ok) {
    $('#rec-body').insertAdjacentHTML('beforeend', `<p class="bad small">${esc(errorOf(r))}</p>`);
    $('#rec-run').disabled = false;
    $('#rec-where').hidden = false;
    return;
  }
  let j = {}; try { j = JSON.parse(r.stdout); } catch { /* text output */ }
  R.out = j.dir || R.out;
  renderRecoverResult(j);
}

function renderRecoverResult(j) {
  const res = j.result;
  const ex = (j.export || [])[0];
  let counts = '';
  if (res) {
    const c = (n, label, cls) => (n ? `<span class="chip ${cls || ''}">${n} ${label}</span>` : '');
    counts = c(res.original, 'original', 'chip-blue') + c(res.verified, 'verified', 'chip-blue') + c(res.ok, 'decompiled') + c(res.partial, 'partly') + c(res.failed, 'failed') + c(res.extracted, 'extracted only');
  } else if (ex) {
    counts = ex.language === 'csharp'
      ? `<span class="chip chip-blue">C# project</span>${ex.builds != null ? `<span class="chip">${ex.builds ? 'builds' : 'build errors: see BUILD_REPORT.md'}</span>` : ''}`
      : `<span class="chip chip-blue">${ex.functions ?? '?'} functions</span>${ex.compile != null ? `<span class="chip">${ex.compile} compile</span>` : ''}`;
  }
  const items = (res?.items || []).slice(0, 300).map((i) => `<div class="rec-row"><span class="mono">${esc(i.name)}</span><span class="${i.status === 'failed' ? 'bad' : i.status === 'partial' ? 'warn' : i.status === 'extracted' ? 'muted' : 'ok'}">${esc(i.status)}</span>${i.note ? `<span class="dt">${esc(i.note)}</span>` : ''}</div>`).join('');
  const steps = (j.next_steps || []).map((s) => `<li>${esc(s)}</li>`).join('');
  $('#rec-body').innerHTML = `
    <div><span class="mono strong">${esc(baseName(R.file))}</span><div class="muted small">${esc(j.what)}</div></div>
    ${fidelityHtml(j.fidelity, j.explain)}
    <div class="rec-counts">${counts}</div>
    ${items ? `<div class="rec-list">${items}</div>` : ''}
    ${steps ? `<div><h2 class="label">NEXT STEPS</h2><ul class="small">${steps}</ul></div>` : ''}
    <p class="small muted">Written to <span class="mono">${esc(j.dir)}</span>. RECOVERY.md there explains what's what.</p>`;
  $('#rec-run').hidden = true;
  $('#rec-open').hidden = false;
  $('#rec-foot').textContent = '';
  addRecent(R.file, `source recovered · ${j.language || ''}`);
}

// ------------------------------------------------------------ automatic
const STEPS = [
  ['info', 'Identify', 'Format, compiler, .NET or native'],
  ['functions', 'Find functions', 'Calls, jumps, unwind data'],
  ['strings', 'Strings and imports', 'Text and library calls'],
  ['export', 'Export source', 'Decompile everything into a buildable project + compile report'],
  ['report', 'Write report', 'summary.md in the run folder'],
];
const A = { job: null, files: [], on: new Set(store.get('autoSteps', ['info', 'functions', 'strings', 'report'])), running: false, stop: false, dir: null };

function renderAuto() {
  $('#auto-count').textContent = `${A.files.length} file${A.files.length === 1 ? '' : 's'}`;
  const col = { ready: 'var(--muted)', queued: 'var(--muted)', running: 'var(--blue-hi)', done: 'var(--green)', failed: 'var(--red)', stopped: 'var(--amber)' };
  $('#auto-files').innerHTML = A.files.map((f, i) => `<div class="afile"><span class="nm" title="${esc(f.path)}">${esc(baseName(f.path))}</span><span class="st" style="color:${col[f.status]}">${f.status}${!A.running && f.status === 'ready' ? ` <button class="link" data-rm="${i}" aria-label="Remove">✕</button>` : ''}</span>${f.detail ? `<span class="dt">${esc(f.detail)}</span>` : ''}</div>`).join('')
    || '<p class="muted small">No files yet.</p>';
  $$('[data-rm]').forEach((b) => { b.onclick = () => { A.files.splice(+b.dataset.rm, 1); renderAuto(); }; });
  $('#auto-steps').innerHTML = STEPS.map(([id, label, hint]) => `<label class="step"><input type="checkbox" data-step="${id}" ${A.on.has(id) ? 'checked' : ''} ${A.running ? 'disabled' : ''}><span><b>${label}</b><span class="muted small">${hint}</span></span></label>`).join('');
  $$('[data-step]').forEach((c) => { c.onchange = () => { c.checked ? A.on.add(c.dataset.step) : A.on.delete(c.dataset.step); store.set('autoSteps', [...A.on]); }; });
  const done = A.files.filter((f) => ['done', 'failed', 'stopped'].includes(f.status)).length;
  $('#auto-foot').textContent = A.running ? `${done} of ${A.files.length} done` : A.dir ? `Results in ${A.dir}` : `Runs on ${window.REKIT_WEB ? 'your rekit server' : 'this computer'}. Results go to ${tools?.runs || 'Documents\\rekit\\runs'}.`;
  $('#auto-run').textContent = A.running ? 'Stop' : 'Start';
  $('#auto-run').disabled = !A.running && !A.files.length;
  $('#auto-open').hidden = !A.dir || A.running;
}
function addAutoFiles(paths) {
  for (const p of paths || []) if (!A.files.some((f) => f.path === p)) A.files.push({ path: p, status: 'ready', detail: '' });
  if (!A.running) A.files.forEach((f) => { if (f.status !== 'ready') { f.status = 'ready'; f.detail = ''; } });
  A.dir = null;
  renderAuto();
}
// A .zip in the list is unpacked into the run folder (`rekit unzip`, which only
// takes out programs and refuses unsafe names and zip bombs), and the programs
// it held join the list right after it.
// Installers and archives (.exe, .7z, .rar, .cab, .msi, DOS .lzh/.arj) are
// looked into the same way; a program that isn't one stays as it is.
const isZip = (p) => /\.zip$/i.test(p);
const maybeArchive = (p) => /\.(exe|7z|rar|cab|msi|lzh|lha|arj)$/i.test(p);
async function expandZips() {
  for (let i = 0; i < A.files.length; i++) {
    const f = A.files[i];
    const zip = isZip(f.path);
    if (!(zip || maybeArchive(f.path)) || A.stop) continue;
    f.status = 'running'; f.detail = zip ? 'Unzipping…' : 'Looking inside…'; renderAuto();
    try {
      const args = ['unzip', f.path, '--out', A.dir + sep + stemOf(f.path) + '-unzipped'];
      if (!zip) args.push('--if-archive');
      const j = await runJson(args, `Automatic: unpack ${baseName(f.path)}`);
      if (j.archive === false) { f.status = 'queued'; f.detail = ''; renderAuto(); continue; }
      const progs = (j.programs || []).map((p) => ({ path: p.path, status: 'queued', detail: '', lines: [] }));
      f.status = progs.length ? 'done' : 'failed';
      f.detail = (zip ? 'zip: ' : '') + j.summary;
      f.lines = [`- **${zip ? 'Unzipped' : 'Unpacked'}:** ${j.summary}`];
      A.files.splice(i + 1, 0, ...progs);
      i += progs.length;
    } catch (e) {
      f.status = 'failed'; f.detail = (zip ? 'unzip: ' : 'unpack: ') + e.message; f.lines = [`- **${zip ? 'unzip' : 'unpack'}** failed: ${e.message}`];
    }
    renderAuto();
  }
}
async function runAuto() {
  // The web version runs Automatic on the server, so it finishes even if this tab is closed (server/web/web.js).
  if (window.rekitWebAuto) return window.rekitWebAuto();
  if (A.running) { A.stop = true; if (A.job != null) cancelJob(A.job); renderAuto(); return; }
  A.running = true; A.stop = false;
  const d = new Date(), pad = (n) => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  try { A.dir = await invoke('new_run_dir', { stamp }); } catch (e) { toast(esc(String(e))); A.running = false; renderAuto(); return; }
  A.files.forEach((f) => { f.status = 'queued'; f.detail = ''; f.lines = []; });
  renderAuto();
  await expandZips();
  for (const f of A.files) {
    if (f.status !== 'queued') continue;
    if (A.stop) { f.status = 'stopped'; continue; }
    f.status = 'running'; renderAuto();
    const facts = [];
    let failed = false, info = null;
    const step = async (id, fn) => {
      if (!A.on.has(id) || A.stop || failed) return;
      f.detail = STEPS.find((s) => s[0] === id)[1] + '…'; renderAuto();
      try { await fn(); } catch (e) { facts.push(`${id}: ${e.message}`); f.lines.push(`- **${id}** failed: ${e.message}`); if (id === 'info') failed = true; }
    };
    await step('info', async () => {
      info = await runJson(['info', f.path], 'Automatic: identify');
      const kind = (info.notes || []).some((n) => /\.NET/i.test(n)) ? '.NET' : 'native';
      facts.push(`${info.format} ${info.arch} ${kind}`);
      f.lines.push(`- **Identify:** ${info.format} ${info.arch}, ${kind}; entry ${info.entry || '–'}; ${(info.notes || []).join('; ') || 'no build hints'}`);
    });
    if (!info && !failed) info = await runJson(['info', f.path]).catch(() => null);
    const dotnet = (info?.notes || []).some((n) => /\.NET/i.test(n));
    await step('functions', async () => {
      if (dotnet) { f.lines.push('- **Functions:** .NET bytecode, see the C# export.'); return; }
      const fns = await runJson(['functions', f.path, '--limit', '1000000'], 'Automatic: functions');
      facts.push(`${fns.length} functions`);
      const named = fns.filter((x) => !/^(sub_|FUN_)/.test(x.name)).length;
      f.lines.push(`- **Functions:** ${fns.length} (${named} with names)`);
    });
    await step('strings', async () => {
      const [s, i] = await Promise.all([runJson(['strings', f.path, '--min', '5', '--limit', '1000000'], 'Automatic: strings'), runJson(['imports', f.path, '--limit', '1000000'], 'Automatic: imports')]);
      facts.push(`${s.length} strings`);
      const libs = [...new Set(i.map((x) => x.library).filter(Boolean))];
      f.lines.push(`- **Strings:** ${s.length}; **imports:** ${i.length} from ${libs.join(', ') || 'no libraries'}`);
    });
    await step('export', async () => {
      const out = A.dir + sep + stemOf(f.path) + '-src';
      const r = await run(['export', f.path, '--out', out, '--json', ...(dotnet ? toolArgs() : nativeArgs())], `Automatic: export ${baseName(f.path)}`, {
        stream: true, tab: null,
        onStart: (id) => { A.job = id; },
        onLine: (t) => { f.detail = 'Export source: ' + t; renderAuto(); },
      });
      A.job = null;
      if (r.cancelled) throw new Error('stopped');
      if (!r.ok) throw new Error(errorOf(r));
      const j = JSON.parse(r.stdout);
      const line = j.language === 'csharp' ? 'C# project' : `${j.functions} functions, ${j.compile ?? '?'} compile`;
      facts.push(line);
      f.lines.push(`- **Source:** ${line} → \`${out}\``);
    });
    f.status = A.stop ? 'stopped' : failed ? 'failed' : 'done';
    f.detail = facts.join(' · ');
    renderAuto();
  }
  if (A.on.has('report')) {
    const md = `# rekit Automatic run ${stamp}\n\n| File | Result |\n|---|---|\n${A.files.map((f) => `| ${baseName(f.path)} | ${f.status}: ${f.detail.replace(/\|/g, '/')} |`).join('\n')}\n\n${A.files.map((f) => `## ${baseName(f.path)}\n\n\`${f.path}\`\n\n${(f.lines || []).join('\n') || '- not run'}\n`).join('\n')}`;
    await invoke('write_report', { path: A.dir + sep + 'summary.md', text: md }).catch((e) => toast(esc(String(e))));
  }
  A.running = false;
  renderAuto();
}

// ------------------------------------------------------------ settings
function openSettings() {
  $('#set-ghidra').value = settings.ghidra || '';
  $('#set-ilspy').value = settings.ilspy || '';
  $('#set-engine').value = settings.engine || '';
  $('#set-found').textContent = tools ? `Using rekit at ${tools.rekit}. ${tools.engine ? 'Built-in decompiler ready.' : 'Built-in decompiler not found.'} ${tools.ghidra ? 'Ghidra found at ' + tools.ghidra + '.' : 'Ghidra not installed (optional).'} ${tools.ilspy ? 'ilspycmd at ' + tools.ilspy + '.' : ''}` : '';
  $('#set-ai-model').value = settings.aiModel;
  $('#set-ai-effort').value = settings.aiEffort;
  $('#set-key').value = '';
  showKeyStatus();
  fillUpdateSettings();
  $('#settings').hidden = false;
  $('#set-ghidra').focus();
}

async function showKeyStatus() {
  let k = { source: 'none' };
  try { k = await invoke('ai_key_status'); } catch { /* no credential store */ }
  $('#set-key-status').textContent = k.source === 'saved' ? `A key ending in …${k.hint} is saved.`
    : k.source === 'environment' ? `Using the key in ANTHROPIC_API_KEY (ending in …${k.hint}). Save one here to use it instead.`
    : 'No key saved yet.';
  $('#set-key-clear').disabled = k.source !== 'saved';
}

// ------------------------------------------------------------ actions, menus, keys
async function act(a) {
  closeMenus();
  if (onboardAct(a)) return; // updates and the tour (onboard.js)
  if (a === 'open') { const p = await browse(true); openMany(p); }
  else if (a === 'close') { if (S.file) closeTab(S); }
  else if (a === 'export') exportSource();
  else if (a === 'view:calls') setGraphMode('calls');
  else if (a === 'view:blocks') setGraphMode('blocks');
  else if (a === 'recover') { const p = await browse(false); if (p) startRecover(p); }
  else if (a === 'recover-open') { if (S.file) startRecover(S.file); }
  else if (a === 'recover-close') { if (!R.running) $('#recover').hidden = true; else toast('Still recovering. Wait for it to finish.'); }
  else if (a.startsWith('view:')) { S.view = a.slice(5); renderView(); }
  else if (a === 'reload') { if (S.file) reloadTab(); }
  else if (a === 'cancel-tab') { for (const [id, j] of jobs) if (j.tab === S) cancelJob(id); }
  else if (a === 'rerun-view') renderView();
  else if (a === 'log') toggleLog();
  else if (a === 'settings') { $('#explain').hidden = true; openSettings(); }
  else if (a === 'settings-close') $('#settings').hidden = true;
  else if (a === 'explain-close') $('#explain').hidden = true;
  else if (a === 'automatic') { $('#auto').hidden = false; renderAuto(); }
  else if (a === 'auto-close') { if (!A.running) $('#auto').hidden = true; else toast('Stop the run first, or let it finish.'); }
  else if (a === 'about') toast(`rekit ${esc($('#version').textContent)}: a small reverse-engineering toolkit for your own programs. MIT licensed.`);
}

function openMany(p) {
  const list = (Array.isArray(p) ? p : p ? [p] : []).filter(Boolean);
  // Open them all as tabs; show the first new one.
  let first = null;
  for (const path of list) {
    if (tabs.some((t) => t.file === path)) { first = first || tabs.find((t) => t.file === path); continue; }
    const st = blank(); st.file = path; tabs.push(st); first = first || st;
  }
  if (first) activate(first);
}

// ------------------------------------------------------------ log panel
function showLog() {
  $('#logpanel').classList.remove('collapsed');
  $('#log-toggle').setAttribute('aria-expanded', 'true');
  store.set('logOpen', true);
}
function toggleLog() {
  const p = $('#logpanel');
  const open = p.classList.toggle('collapsed') === false;
  $('#log-toggle').setAttribute('aria-expanded', String(open));
  store.set('logOpen', open);
  if (open) $('#log').scrollTop = $('#log').scrollHeight;
}
function wireLog() {
  const p = $('#logpanel');
  p.style.setProperty('--log-h', store.get('logH', 150) + 'px');
  if (!store.get('logOpen', true)) { p.classList.add('collapsed'); $('#log-toggle').setAttribute('aria-expanded', 'false'); }
  $('#log-toggle').onclick = toggleLog;
  $('#log-clear').onclick = () => { $('#log').innerHTML = ''; };
  $('#log-cancel').onclick = () => { const id = +$('#log-cancel').dataset.job; if (id) cancelJob(id); };
  // Drag the top edge to resize.
  const grip = $('#log-grip');
  grip.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    grip.setPointerCapture(e.pointerId);
    const y0 = e.clientY, h0 = $('#log').getBoundingClientRect().height;
    const move = (ev) => {
      const h = Math.max(60, Math.min(window.innerHeight * 0.6, h0 + (y0 - ev.clientY)));
      p.style.setProperty('--log-h', h + 'px');
      if (p.classList.contains('collapsed')) showLog();
    };
    const up = () => {
      grip.removeEventListener('pointermove', move);
      grip.removeEventListener('pointerup', up);
      store.set('logH', Math.round($('#log').getBoundingClientRect().height));
    };
    grip.addEventListener('pointermove', move);
    grip.addEventListener('pointerup', up);
  });
}

function closeMenus() { $$('.menu.open').forEach((m) => { m.classList.remove('open'); m.querySelector('.menu-btn').setAttribute('aria-expanded', 'false'); }); }

function wire() {
  $$('.menu-btn').forEach((b) => {
    b.addEventListener('click', (e) => {
      if (b.dataset.act) { act(b.dataset.act); return; }
      const m = b.parentElement, was = m.classList.contains('open');
      closeMenus();
      if (!was) { m.classList.add('open'); b.setAttribute('aria-expanded', 'true'); }
      e.stopPropagation();
    });
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.menu')) closeMenus();
    const b = e.target.closest('[data-act]');
    if (b && !b.classList.contains('menu-btn') && !b.closest('#view')) act(b.dataset.act);
  });
  $$('[data-side]').forEach((b) => { b.onclick = () => { S.side = b.dataset.side; renderSide(); }; });
  $$('[data-view]').forEach((b) => { b.onclick = () => { S.view = b.dataset.view; renderView(); }; });
  $('#filter').addEventListener('input', (e) => { S.filter = e.target.value; renderSide(); });
  $('#goto').addEventListener('keydown', (e) => { if (e.key === 'Enter') { goTo(e.target.value); e.target.select(); } });
  $('#drop').onclick = () => act('open');
  $('#recover-drop').onclick = () => act('recover');
  $('#rec-run').onclick = runRecover;
  $('#rec-open').onclick = () => R.out && invoke('open_folder', { path: R.out });
  $('#rec-where').onclick = async () => {
    if (!T) return;
    const dir = await T.dialog.open({ directory: true, title: 'Where should the source go?' });
    if (dir) { R.out = dir.replace(/[\\/]$/, '') + sep + stemOf(R.file) + '-source'; renderRecoverPlan(); }
  };
  $('#save').onclick = saveNames;
  $('#revert').onclick = () => { const f = S.functions.find((x) => x.addr === S.sel); if (f) fillInspector(f); };
  $('#in-name').addEventListener('keydown', (e) => { if (e.key === 'Enter') saveNames(); });
  $('#auto-drop').onclick = async () => { const p = await browse(true); if (p) addAutoFiles(Array.isArray(p) ? p : [p]); };
  $('#auto-run').onclick = runAuto;
  $('#ai-explain').onclick = explain;
  $('#ex-apply').onclick = applyExplain;
  $('#set-key-save').onclick = async () => {
    try { await invoke('ai_set_key', { key: $('#set-key').value }); $('#set-key').value = ''; toast('API key saved in the credential store.'); } catch (e) { toast(esc(String(e))); }
    showKeyStatus();
  };
  $('#set-key-clear').onclick = async () => {
    try { await invoke('ai_clear_key'); toast('API key removed.'); } catch (e) { toast(esc(String(e))); }
    showKeyStatus();
  };
  $('#auto-open').onclick = () => A.dir && invoke('open_folder', { path: A.dir });
  $('#set-ghidra-browse').onclick = async () => { if (!T) return; const d = await T.dialog.open({ directory: true, title: 'Ghidra folder (the one holding support\\analyzeHeadless.bat)' }); if (d) $('#set-ghidra').value = d; };
  $('#set-ilspy-browse').onclick = async () => { if (!T) return; const p = await T.dialog.open({ title: 'ilspycmd.exe' }); if (p) $('#set-ilspy').value = p; };
  $('#set-save').onclick = async () => {
    if ($('#set-key').value.trim()) {
      try { await invoke('ai_set_key', { key: $('#set-key').value }); $('#set-key').value = ''; } catch (e) { toast(esc(String(e))); return; }
    }
    settings = { ghidra: $('#set-ghidra').value.trim(), ilspy: $('#set-ilspy').value.trim(), engine: $('#set-engine').value,
      aiModel: $('#set-ai-model').value, aiEffort: $('#set-ai-effort').value, updates: $('#set-updates').checked };
    store.set('settings', settings);
    $('#settings').hidden = true;
    tabs.forEach((t) => t.cache.clear());
    await loadTools();
    if (S.file) renderView();
    toast(tools?.ghidra || !settings.ghidra ? 'Settings saved.' : 'Saved, but that folder doesn\'t look like Ghidra: it needs support\\analyzeHeadless.bat inside.');
  };

  document.addEventListener('keydown', (e) => {
    const typing = /INPUT|TEXTAREA/.test(document.activeElement?.tagName);
    const k = e.key.toLowerCase();
    if (e.ctrlKey && k === 'o') { e.preventDefault(); act('open'); }
    else if (e.ctrlKey && (k === 'w' || k === 'f4')) { e.preventDefault(); if (S.file) closeTab(S); }
    else if (e.ctrlKey && k === 'tab') { e.preventDefault(); cycleTab(e.shiftKey ? -1 : 1); }
    else if (e.ctrlKey && (k === 'pagedown' || k === 'pageup')) { e.preventDefault(); cycleTab(k === 'pagedown' ? 1 : -1); }
    else if (e.ctrlKey && k === 'j') { e.preventDefault(); toggleLog(); }
    else if (!typing && !e.ctrlKey && !e.altKey && S.file && S.view === 'cfg' && (k === 'b' || k === 'c')) setGraphMode(k === 'b' ? 'blocks' : 'calls');
    else if (e.ctrlKey && e.key.toLowerCase() === 'k') { e.preventDefault(); $('#goto').focus(); $('#goto').select(); }
    else if (e.key === 'Escape') { closeMenus(); if (!$('#explain').hidden) $('#explain').hidden = true; else if (!$('#whatsnew').hidden) $('#whatsnew').hidden = true; else if (!$('#settings').hidden) $('#settings').hidden = true; else if (!$('#recover').hidden) act('recover-close'); else if (!$('#auto').hidden) act('auto-close'); }
    else if (!typing && S.file && ['1', '2', '3', '4'].includes(e.key)) { S.view = ['c', 'asm', 'cfg', 'hex'][+e.key - 1]; renderView(); }
  });

  // Files dragged onto the window: Tauri hands over their paths.
  if (T?.webview?.getCurrentWebview) {
    T.webview.getCurrentWebview().onDragDropEvent((ev) => {
      const p = ev.payload;
      // On the Start screen, the zone under the pointer decides: take apart, or recover source.
      let target = $('#drop');
      if (!$('#auto').hidden) target = $('#auto-drop');
      else if (!$('#start').hidden && p.position) {
        const r = window.devicePixelRatio || 1;
        const el = document.elementFromPoint(p.position.x / r, p.position.y / r);
        if (el?.closest('#recover-drop')) target = $('#recover-drop');
      }
      $$('.dropzone.over').forEach((z) => { if (z !== target) z.classList.remove('over'); });
      if (p.type === 'enter' || p.type === 'over') target.classList.add('over');
      else target.classList.remove('over');
      if (p.type === 'drop' && p.paths?.length) {
        if (!$('#auto').hidden) addAutoFiles(p.paths);
        else if (!$('#recover').hidden && !R.running) startRecover(p.paths[0]);
        else if (target.id === 'recover-drop') startRecover(p.paths[0]);
        else openMany(p.paths);
      }
    });
  }
}

wire();
updateExplainButton();
wireLog();
show('start');
renderRecent();
renderTabs();
loadTools();
// Files that were open last time come back as tabs; each loads when shown.
(() => {
  const saved = store.get('tabs', null);
  if (!saved || !Array.isArray(saved.files) || !saved.files.length) return;
  tabs = saved.files.filter((f) => typeof f === 'string').map((f) => { const st = blank(); st.file = f; return st; });
  if (tabs.length) activate(tabs[Math.min(Math.max(0, saved.active | 0), tabs.length - 1)]);
})();

