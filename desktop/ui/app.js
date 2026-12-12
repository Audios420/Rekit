// rekit desktop window. Every analysis is a `rekit ... --json` run through the
// Rust side (src/main.rs), so this file only draws what rekit returns.
'use strict';

const T = window.__TAURI__;
const invoke = (cmd, args) => (T ? T.core.invoke(cmd, args) : window.REKIT_MOCK.invoke(cmd, args));
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sep = navigator.userAgent.includes('Windows') ? '\\' : '/';
const baseName = (p) => p.split(/[\\/]/).pop();
const stemOf = (p) => baseName(p).replace(/\.[^.]+$/, '');
const shortAddr = (a) => a.replace(/^0x/, '').slice(-8);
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

function log(args, ok, note) {
  const shown = args.map((a) => (a === S.file ? baseName(a) : /\s/.test(a) ? `"${a}"` : a)).join(' ');
  const line = document.createElement('div');
  line.innerHTML = `<span class="p">›</span> ${esc(shown)} <span class="${ok ? 'r-ok' : 'r-bad'}">${esc(note)}</span>`;
  const box = $('#log');
  box.appendChild(line);
  while (box.children.length > 60) box.firstChild.remove();
  box.scrollTop = box.scrollHeight;
}

async function run(args, label) {
  const t0 = performance.now();
  busy(+1, label);
  try {
    const r = await invoke('rekit', { args });
    const secs = ((performance.now() - t0) / 1000).toFixed(1) + ' s';
    log(args.filter((a) => a !== '--json'), r.ok, r.ok ? `ok, ${secs}` : errorOf(r));
    return r;
  } catch (e) {
    log(args, false, String(e));
    return { ok: false, stdout: '', stderr: 'error: ' + String(e) };
  } finally {
    busy(-1);
  }
}

async function runJson(args, label) {
  const r = await run([...args, '--json'], label);
  if (!r.ok) throw new Error(errorOf(r));
  try { return JSON.parse(r.stdout); } catch { throw new Error('rekit gave output that is not JSON'); }
}
// With --json, rekit reports a failure as {"ok":false,"error":"..."} on stdout; otherwise as "error: ..." on stderr.
function errorOf(r) {
  try { const j = JSON.parse(r.stdout); if (j && j.error) return String(j.error); } catch { /* not JSON */ }
  return cleanErr(r.stderr) || (r.stdout || '').trim().split('\n').pop() || 'rekit failed';
}
const cleanErr = (s) => (s || '').trim().split('\n').filter((l) => l.startsWith('error')).map((l) => l.replace(/^error:\s*/, '')).join('\n') || (s || '').trim();

function toast(html, action) {
  const t = $('#toast');
  t.innerHTML = html + (action ? ` <button class="link act">${esc(action.label)}</button>` : '');
  t.hidden = false;
  if (action) t.querySelector('.act').onclick = action.run;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, action ? 12000 : 5000);
}

// ------------------------------------------------------------ state
let S = blank();
function blank() {
  return { file: null, info: null, dotnet: false, functions: [], byName: new Map(), imports: [], strings: [],
    notes: { names: {}, comments: {} }, sel: null, view: store.get('view', 'c'), side: 'functions', cache: new Map(), filter: '', loadErr: '' };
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
    filters: [{ name: 'Programs', extensions: ['exe', 'dll', 'so', 'elf', 'bin', 'out', 'jar', 'class', 'pyc', 'zip', 'love'] }, { name: 'All files', extensions: ['*'] }] });
}

// ------------------------------------------------------------ opening a file
async function openFile(path) {
  if (!path) return;
  S = blank();
  S.file = path;
  show('work');
  $('#ws-name').textContent = baseName(path);
  $('#ws-format').textContent = '…';
  $('#ws-kind').textContent = 'analyzing';
  $('#ws-facts').textContent = '';
  $('#side-list').innerHTML = '<div class="more"><span class="spinner"></span>Finding functions…</div>';
  $('#view').innerHTML = '';
  renderTabs();
  try {
    S.info = await runJson(['info', path], 'Identifying');
  } catch (e) {
    $('#side-list').innerHTML = '';
    $('#view').innerHTML = placeholder('rekit could not read this file', esc(e.message));
    $('#ws-format').textContent = 'unknown';
    $('#ws-kind').textContent = 'not a program rekit reads';
    return;
  }
  const notes = S.info.notes || [];
  S.dotnet = notes.some((n) => /\.NET|managed|CLR/i.test(n));
  if (S.dotnet && S.view !== 'c') S.view = 'c';
  const kind = S.dotnet ? '.NET (C#)' : (notes.find((n) => /compiler|built with|MSVC|GCC|Go |Rust|Unity|Python|VB6|UPX|packed/i.test(n)) || 'native code');
  $('#ws-format').textContent = `${S.info.format} · ${S.info.arch}`;
  $('#ws-kind').textContent = kind.length > 48 ? kind.slice(0, 46) + '…' : kind;

  const [imps, strs, nts] = await Promise.all([
    runJson(['imports', path, '--limit', '100000'], 'Reading imports').catch(() => []),
    runJson(['strings', path, '--min', '5', '--limit', '50000'], 'Reading strings').catch(() => []),
    runJson(['notes', path], 'Reading your notes').catch(() => null),
  ]);
  S.imports = imps; S.strings = strs; if (nts) S.notes = nts;
  if (!S.dotnet) {
    try {
      S.functions = await runJson(['functions', path, '--limit', '1000000'], 'Finding functions');
    } catch (e) {
      S.loadErr = e.message;
    }
  }
  indexFunctions();
  $('#ws-facts').textContent = `entry ${S.info.entry || '–'} · base ${S.info.image_base} · ${S.functions.length} functions · ${S.imports.length} imports`;
  addRecent(path, `${S.info.format} ${S.info.arch} · ${S.dotnet ? '.NET' : S.functions.length + ' functions'}`);
  updateNotesStatus();
  renderSide();
  const first = S.byName.get('main') || S.byName.get('WinMain') || containing(S.info.entry) || S.functions[0];
  if (first) select(first.addr); else renderView();
  window.dispatchEvent(new CustomEvent('rekit:file-opened', { detail: { path } }));
}

function indexFunctions() {
  S.byName = new Map(S.functions.map((f) => [f.name, f]));
}
function containing(addr) {
  const a = addr != null ? toNum(addr) : null;
  if (a == null) return null;
  return S.functions.find((f) => { const s = toNum(f.addr); return a >= s && a < s + BigInt(Math.max(1, f.size)); }) || null;
}
function updateNotesStatus() {
  const n = Object.keys(S.notes.names || {}).length, c = Object.keys(S.notes.comments || {}).length;
  $('#status-notes').textContent = S.file ? `${n} names · ${c} comments saved in ${baseName(S.file)}.rekit.json` : '';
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
  const sel = f.addr;
  $('#callers').innerHTML = '<div class="more"><span class="spinner"></span></div>';
  $('#callees').innerHTML = '';
  const [refs, cg] = await Promise.all([
    runJson(['xrefs', S.file, '--to', f.addr, '--limit', '500'], 'Finding callers').catch(() => []),
    runJson(['callgraph', S.file, '--at', f.addr], 'Finding calls').catch(() => []),
  ]);
  if (S.sel !== sel) return;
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
  $('#refs-title').textContent = `REFERENCES TO ${what === 'string' ? 'STRING' : target.toUpperCase()}`;
  $('#callers').innerHTML = '<div class="more"><span class="spinner"></span></div>';
  $('#callees').innerHTML = '';
  const refs = await runJson(['xrefs', S.file, '--to', target, '--limit', '500'], 'Finding references').catch((e) => ({ err: e.message }));
  if (refs.err) { $('#callers').innerHTML = `<div class="muted small">${esc(refs.err)}</div>`; return; }
  $('#callers').innerHTML = refs.length
    ? refs.map((r) => `<button class="ref" data-goto="${esc(r.from)}"><span>${esc(r.function || '?')}</span><span class="m">${esc(r.from)}</span></button>`).join('')
    : '<div class="muted small">Nothing in the code refers to it directly.</div>';
  wireRefs();
}

async function saveNames() {
  const f = S.functions.find((x) => x.addr === S.sel);
  if (!f) return;
  const name = $('#in-name').value.trim(), comment = $('#in-comment').value;
  let changed = false;
  if (name && name !== $('#in-name').dataset.orig) {
    const r = await run(['rename', S.file, f.addr, name], 'Renaming');
    if (!r.ok) { toast(esc(errorOf(r))); return; }
    changed = true;
  }
  if (comment !== $('#in-comment').dataset.orig) {
    const r = await run(['comment', S.file, f.addr, comment], 'Saving comment');
    if (!r.ok) { toast(esc(errorOf(r))); return; }
    changed = true;
  }
  if (!changed) return;
  await refreshNotes(f.addr);
  toast('Saved. Every view, decompile and export now uses it.');
}

// ------------------------------------------------------------ center views
function placeholder(title, body) {
  return `<div class="placeholder"><h3>${title}</h3><div>${body}</div></div>`;
}
function loading(text) {
  return `<div class="placeholder"><span class="spinner"></span>${esc(text)}</div>`;
}

async function cached(key, make) {
  if (!S.cache.has(key)) S.cache.set(key, make().catch((e) => ({ __err: e.message })));
  return S.cache.get(key);
}

async function renderView() {
  renderTabs();
  store.set('view', S.view);
  const f = S.functions.find((x) => x.addr === S.sel);
  const view = $('#view');
  $('#view-title').textContent = f ? `${f.name} · ${f.addr} · ${f.size} bytes` : (S.dotnet ? 'whole assembly' : '');
  const token = (renderView.token = (renderView.token || 0) + 1);
  const still = () => token === renderView.token;

  if (S.view === 'c') {
    if (S.dotnet) {
      view.innerHTML = loading('Decompiling the assembly with ILSpy…');
      const r = await cached('c:all', () => runJson(['decompile', S.file, '--with', 'ilspy', ...toolArgs()], 'Decompiling (ILSpy)'));
      if (!still()) return;
      view.innerHTML = r.__err ? decompileError(r.__err, true) : codeHtml(r.code || '', 'cs');
      wireCode();
      return;
    }
    if (!f) { view.innerHTML = placeholder('Pick a function', 'Choose one on the left, or type an address or name in Go to (Ctrl K).'); return; }
    view.innerHTML = loading(usesGhidra()
      ? `Decompiling ${f.name} with Ghidra… The first time for a file, Ghidra analyzes the whole program, which can take a few minutes. After that it takes seconds.`
      : `Decompiling ${f.name}…`);
    const r = await cached('c:' + f.addr, () => runJson(['decompile', S.file, '--at', f.addr, ...nativeArgs()], 'Decompiling'));
    if (!still()) return;
    const item = Array.isArray(r) ? r[0] : null;
    view.innerHTML = r.__err ? decompileError(r.__err, false) : item?.code ? codeHtml(item.code, 'c') : decompileError(item?.error || 'Ghidra returned nothing for this function.', false);
    wireCode();
    return;
  }
  if (!f) { view.innerHTML = placeholder(S.dotnet ? 'Not for .NET' : 'Pick a function', S.dotnet ? '.NET programs are bytecode: use Decompile for their C#.' : 'Choose one on the left.'); return; }

  if (S.view === 'asm' || S.view === 'cfg') {
    view.innerHTML = loading('Disassembling…');
    const lines = await cached('asm:' + f.addr, () => runJson(['disasm', S.file, '--at', f.addr, '--until-ret', '--count', '20000'], 'Disassembling'));
    let cfg = null;
    if (S.view === 'cfg') cfg = await cached('cfg:' + f.addr, () => runJson(['cfg', S.file, '--at', f.addr], 'Building the graph'));
    if (!still()) return;
    if (lines.__err) { view.innerHTML = placeholder('Could not disassemble', esc(lines.__err)); return; }
    if (S.view === 'asm') { view.innerHTML = asmHtml(lines); wireCode(); return; }
    if (cfg.__err) { view.innerHTML = placeholder('Could not build the graph', esc(cfg.__err)); return; }
    view.innerHTML = cfgHtml(cfg, lines);
    view.querySelectorAll('[data-blk]').forEach((a) => { a.onclick = () => { const t = view.querySelector(`#b-${a.dataset.blk}`); if (t) t.scrollIntoView({ block: 'center', behavior: 'smooth' }); }; });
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
function cfgHtml(cfg, lines) {
  const blocks = cfg.blocks || [];
  if (!blocks.length) return placeholder('No blocks', 'rekit found no basic blocks for this function.');
  const id = (a) => a.replace(/^0x/, '');
  const inBlock = (b) => { const s = toNum(b.start), e = toNum(b.end); return lines.filter((l) => { const a = toNum(l.addr); return a >= s && a < e; }); };
  return `<div class="cfg">${blocks.map((b, k) => {
    const body = inBlock(b).map((l) => `<div>${esc(l.text)}${l.comment ? ` <span class="cm" style="color:var(--green)">; ${esc(l.comment)}</span>` : ''}</div>`).join('');
    const succ = (b.succs || []).map((s) => `<a data-blk="${id(s)}">${esc(s)}</a>`).join('');
    return `${k ? '<div class="arrow">↓</div>' : ''}<div class="blk${k === 0 ? ' entry' : ''}" id="b-${id(b.start)}"><div class="blk-h"><span>${esc(b.start)}${k === 0 ? ' · entry' : ''}</span><span class="x">${b.instructions} instr. · ${esc(b.exit)}</span></div>${body}${succ ? `<div class="blk-succ">then →${succ}</div>` : ''}</div>`;
  }).join('')}</div>`;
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
  const f = S.functions.find((x) => x.addr === X.sel);
  if (!f || !X.result) return;
  const picked = (k) => $$(`[data-pick="${k}"]`).filter((c) => c.checked);
  const steps = [];
  if (picked('name').length) {
    const n = $('#ex-name').value.trim();
    if (!validName(n)) { toast(`“${esc(n)}” isn't a name rekit accepts: letters, digits and _, not starting with a digit or sub_.`); return; }
    if (n !== f.name) steps.push(['rename', S.file, f.addr, n]);
  }
  if (picked('fcomment').length) steps.push(['comment', S.file, f.addr, $('#ex-fcomment').value.trim()]);
  for (const c of picked('line')) {
    const i = +c.dataset.i;
    const text = $(`[data-line-text="${i}"]`).value.trim();
    if (text) steps.push(['comment', S.file, X.result.comments[i].address, text]);
  }
  $('#ex-apply').disabled = true;
  let done = 0;
  for (const args of steps) {
    const r = await run(args, args[0] === 'rename' ? 'Renaming' : 'Saving comment');
    if (!r.ok) { toast(`${done ? `Applied ${done}, then: ` : ''}${esc(errorOf(r))}`); break; }
    done++;
  }
  $('#explain').hidden = true;
  await refreshNotes(f.addr);
  if (done === steps.length) toast(`Applied ${done} change${done === 1 ? '' : 's'}. Every view, decompile and export now uses them.`);
}

// After a rename or comment: reload names and comments, redraw.
async function refreshNotes(addr) {
  const [fns, nts] = await Promise.all([runJson(['functions', S.file, '--limit', '1000000'], 'Updating').catch(() => null), runJson(['notes', S.file]).catch(() => null)]);
  if (fns) { S.functions = fns; indexFunctions(); }
  if (nts) S.notes = nts;
  S.cache.clear();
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
  if (!S.file || !T) return;
  const dir = await T.dialog.open({ directory: true, title: 'Where should the source project go?' });
  if (!dir) return;
  const out = dir.replace(/[\\/]$/, '') + sep + stemOf(S.file) + '-src';
  toast('Exporting… this decompiles every function, so it can take a while.');
  const r = await run(['export', S.file, '--out', out, '--json', ...(S.dotnet ? toolArgs() : nativeArgs())], 'Exporting source');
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
  reconstruction: ['Reconstructed C, not the original', 'warn'],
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
const A = { files: [], on: new Set(store.get('autoSteps', ['info', 'functions', 'strings', 'report'])), running: false, stop: false, dir: null };

function renderAuto() {
  $('#auto-count').textContent = `${A.files.length} file${A.files.length === 1 ? '' : 's'}`;
  const col = { ready: 'var(--muted)', queued: 'var(--muted)', running: 'var(--blue-hi)', done: 'var(--green)', failed: 'var(--red)', stopped: 'var(--amber)' };
  $('#auto-files').innerHTML = A.files.map((f, i) => `<div class="afile"><span class="nm" title="${esc(f.path)}">${esc(baseName(f.path))}</span><span class="st" style="color:${col[f.status]}">${f.status}${!A.running && f.status === 'ready' ? ` <button class="link" data-rm="${i}" aria-label="Remove">✕</button>` : ''}</span>${f.detail ? `<span class="dt">${esc(f.detail)}</span>` : ''}</div>`).join('')
    || '<p class="muted small">No files yet.</p>';
  $$('[data-rm]').forEach((b) => { b.onclick = () => { A.files.splice(+b.dataset.rm, 1); renderAuto(); }; });
  $('#auto-steps').innerHTML = STEPS.map(([id, label, hint]) => `<label class="step"><input type="checkbox" data-step="${id}" ${A.on.has(id) ? 'checked' : ''} ${A.running ? 'disabled' : ''}><span><b>${label}</b><span class="muted small">${hint}</span></span></label>`).join('');
  $$('[data-step]').forEach((c) => { c.onchange = () => { c.checked ? A.on.add(c.dataset.step) : A.on.delete(c.dataset.step); store.set('autoSteps', [...A.on]); }; });
  const done = A.files.filter((f) => ['done', 'failed', 'stopped'].includes(f.status)).length;
  $('#auto-foot').textContent = A.running ? `${done} of ${A.files.length} done` : A.dir ? `Results in ${A.dir}` : `Runs on this computer. Results go to ${tools?.runs || 'Documents\\rekit\\runs'}.`;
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
async function runAuto() {
  if (A.running) { A.stop = true; return; }
  A.running = true; A.stop = false;
  const d = new Date(), pad = (n) => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  try { A.dir = await invoke('new_run_dir', { stamp }); } catch (e) { toast(esc(String(e))); A.running = false; renderAuto(); return; }
  A.files.forEach((f) => { f.status = 'queued'; f.detail = ''; f.lines = []; });
  renderAuto();
  for (const f of A.files) {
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
      const r = await run(['export', f.path, '--out', out, '--json', ...(dotnet ? toolArgs() : nativeArgs())], 'Automatic: export');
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
  if (a === 'open') { const p = await browse(false); if (p) openFile(p); }
  else if (a === 'close') { S = blank(); show('start'); renderRecent(); updateNotesStatus(); }
  else if (a === 'export') exportSource();
  else if (a === 'recover') { const p = await browse(false); if (p) startRecover(p); }
  else if (a === 'recover-open') { if (S.file) startRecover(S.file); }
  else if (a === 'recover-close') { if (!R.running) $('#recover').hidden = true; else toast('Still recovering. Wait for it to finish.'); }
  else if (a.startsWith('view:')) { S.view = a.slice(5); renderView(); }
  else if (a === 'reload') { if (S.file) openFile(S.file); }
  else if (a === 'settings') { $('#explain').hidden = true; openSettings(); }
  else if (a === 'settings-close') $('#settings').hidden = true;
  else if (a === 'explain-close') $('#explain').hidden = true;
  else if (a === 'automatic') { $('#auto').hidden = false; renderAuto(); }
  else if (a === 'auto-close') { if (!A.running) $('#auto').hidden = true; else toast('Stop the run first, or let it finish.'); }
  else if (a === 'about') toast(`rekit ${esc($('#version').textContent)}: a small reverse-engineering toolkit for your own programs. MIT licensed.`);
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
    S.cache.clear();
    await loadTools();
    if (S.file) renderView();
    toast(tools?.ghidra || !settings.ghidra ? 'Settings saved.' : 'Saved, but that folder doesn\'t look like Ghidra: it needs support\\analyzeHeadless.bat inside.');
  };

  document.addEventListener('keydown', (e) => {
    const typing = /INPUT|TEXTAREA/.test(document.activeElement?.tagName);
    if (e.ctrlKey && e.key.toLowerCase() === 'o') { e.preventDefault(); act('open'); }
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
        else openFile(p.paths[0]);
      }
    });
  }
}

wire();
updateExplainButton();
show('start');
renderRecent();
renderTabs();
loadTools();
