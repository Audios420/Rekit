// Update notices and the getting-started tour. Loaded after app.js and uses its
// helpers ($, esc, store, toast, invoke, settings, S).
//
// Updates are notify-only: once a day the window asks GitHub which release is
// newest. If it's newer than this copy, a bar says so and links to the release
// page. rekit never downloads or installs anything by itself.
'use strict';

// ------------------------------------------------------------ versions
function parseVersion(v) {
  const m = String(v ?? '').trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/);
  return m ? { n: [+m[1], +m[2], +(m[3] || 0)], pre: m[4] || '' } : null;
}
// Is version a newer than b? A release beats a pre-release of the same number.
function isNewer(a, b) {
  const x = parseVersion(a), y = parseVersion(b);
  if (!x || !y) return false;
  for (let i = 0; i < 3; i++) if (x.n[i] !== y.n[i]) return x.n[i] > y.n[i];
  return !x.pre && !!y.pre;
}

// ------------------------------------------------------------ updates
const UPD = { info: null, latest: null, checking: false };
const DAY = 86400000;
const updatesOn = () => settings.updates !== false;

async function appInfo() {
  if (!UPD.info) UPD.info = await invoke('app_info').catch(() => ({ version: '', update_repo: null }));
  return UPD.info;
}
const releasesUrl = (repo) => `https://github.com/${repo}/releases`;

// Ask GitHub for the newest release. manual: from "Check now" / Help, so always
// ask and always say what happened; otherwise at most once a day, and quietly.
async function checkUpdates(manual) {
  // The web version (server/) is updated by its server, not from GitHub
  // releases: Help › Check for updates asks the server's updater instead.
  if (window.REKIT_WEB) { if (manual && window.rekitWebCheckUpdates) window.rekitWebCheckUpdates(); return; }
  const { version, update_repo: repo } = await appInfo();
  if (!repo) {
    if (manual) toast('This copy of rekit wasn\'t built from a GitHub repo, so it has nowhere to check for updates. Builds made by GitHub Actions, or by build.ps1 in a clone of the repo, can check.');
    return;
  }
  const saved = store.get('update', {});
  if (!manual) {
    if (saved.latest) showUpdate(saved.latest, false);
    if (!updatesOn() || Date.now() - (saved.checked || 0) < DAY) return;
  }
  if (UPD.checking) return;
  UPD.checking = true;
  try {
    let r;
    try {
      r = await fetch(`https://api.github.com/repos/${repo}/releases/latest`, { headers: { Accept: 'application/vnd.github+json' }, cache: 'no-store' });
    } catch {
      if (manual) toast('Couldn\'t reach GitHub. Check the internet connection and try again.');
      return;
    }
    if (r.status === 404) {
      store.set('update', { checked: Date.now(), latest: null });
      $('#update-bar').hidden = true;
      if (manual) toast(`No published release found at github.com/${esc(repo)}. If the repo is private, rekit can't see its releases.`);
      return;
    }
    if (!r.ok) {
      // Rate-limited or GitHub trouble: don't ask again for a day either way.
      store.set('update', { ...saved, checked: Date.now() });
      if (manual) toast(`GitHub didn't answer the update check (HTTP ${r.status}). Try again later.`);
      return;
    }
    const j = await r.json();
    const url = typeof j.html_url === 'string' && j.html_url.startsWith(releasesUrl(repo) + '/') ? j.html_url : releasesUrl(repo) + '/latest';
    const latest = { version: String(j.tag_name || ''), name: String(j.name || ''), notes: String(j.body || '').slice(0, 20000), url, published: String(j.published_at || '') };
    store.set('update', { checked: Date.now(), latest });
    showUpdate(latest, manual);
    if (manual && !isNewer(latest.version, version)) toast(`You have the newest version (${esc(version)}).`);
  } finally {
    UPD.checking = false;
  }
}

function showUpdate(latest, manual) {
  const bar = $('#update-bar');
  const cur = UPD.info?.version;
  if (!latest || !isNewer(latest.version, cur) || (!manual && store.get('update.skip', '') === latest.version)) { bar.hidden = true; return; }
  UPD.latest = latest;
  const v = latest.version.replace(/^v/i, '');
  bar.innerHTML = `<span><b>rekit ${esc(v)} is out.</b> <span class="muted">You have ${esc(cur)}.</span></span>`
    + '<div class="grow"></div>'
    + (latest.notes.trim() ? '<button class="link" data-act="whatsnew">What\'s new</button>' : '')
    + '<button class="primary" data-act="update-open">Download</button>'
    + '<button class="link" data-act="update-skip">Skip this version</button>'
    + '<button class="icon-btn" data-act="update-hide" aria-label="Hide until next launch"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button>';
  bar.hidden = false;
}

function openWhatsNew() {
  const l = UPD.latest;
  if (!l) return;
  $('#wn-title').textContent = `What's new in ${l.name || 'rekit ' + l.version.replace(/^v/i, '')}`;
  $('#wn-notes').textContent = l.notes.trim() || 'This release has no notes.';
  $('#wn-foot').textContent = l.published ? `Released ${new Date(l.published).toLocaleDateString()}` : '';
  $('#whatsnew').hidden = false;
}

// The release page in the browser: the installer is attached there.
async function openRelease() {
  const l = UPD.latest;
  const { update_repo: repo } = await appInfo();
  if (!repo) return;
  try {
    await invoke('open_release', { url: l?.url || releasesUrl(repo) + '/latest' });
    toast('The download page is open in your browser. Run the new setup .exe from there; it updates this copy and keeps your settings.');
  } catch (e) {
    toast(esc(String(e)));
  }
}

// Settings dialog: the daily-check box and "Check now".
function fillUpdateSettings() {
  $('#set-updates').checked = updatesOn();
  const repo = UPD.info?.update_repo;
  $('#set-updates').disabled = !repo;
  $('#set-check-now').disabled = !repo;
  if (!repo) $('#set-updates-note').textContent = 'This copy wasn\'t built from a GitHub repo, so it can\'t check for updates.';
}

// ------------------------------------------------------------ getting-started tour
// Each step points at a part of the window by its data-tour name. Steps whose
// part isn't on screen show their card in the middle instead.
const TOUR = {
  start: [
    { at: 'drop', title: 'Open a program', body: 'Drop an .exe, .dll or Linux program here, or click to pick one. ' + (window.REKIT_WEB ? 'It goes only to your own rekit server, where rekit works on it.' : 'rekit works on your computer only: nothing is uploaded.') },
    { at: 'tools', title: 'What can decompile it', body: 'These cards show what rekit found. Native x86 and x64 code decompiles out of the box. .NET and Unity programs need ilspycmd for their C#.' },
    { at: 'automatic', title: 'Many files at once', body: 'Automatic takes a pile of files and writes a report, and a source project if you want one, for each.' },
    { at: 'goto', title: 'Go anywhere', body: 'Ctrl K jumps to an address, a function name or a string. Once you open a file, a few more tips show you around the workspace.' },
  ],
  work: [
    { at: 'nav', title: 'Everything rekit found', body: 'Every function, import and string. Click a function to open it. Click an import or string to see which code uses it.' },
    { at: 'views', title: 'Four ways to look', body: 'Decompile (C or C#), Disassembly, Graph and Hex. Keys 1 to 4 switch between them.' },
    { at: 'inspector', title: 'Name things as you go', body: 'Rename the function or add a comment, then Save. Every view, decompile and export uses your names. Below: who calls it, and what it calls.' },
    { at: 'export', title: 'Get source you can build', body: 'Export source writes a project you can compile, with BUILD_REPORT.md listing what built. That\'s the tour. Help › Getting-started tour shows it again.' },
  ],
};
const TR = { part: null, i: 0 };
const tourDone = () => store.get('tour', { start: false, work: false });
function markTour(part) { const t = tourDone(); t[part] = true; store.set('tour', t); }

// Another dialog or menu is up: don't start a tour over it.
const busyScreen = () => !$('#auto').hidden || !$('#settings').hidden || !$('#whatsnew').hidden || !!document.querySelector('.menu.open');

function startTour(part) {
  if (!TOUR[part]) return;
  TR.part = part; TR.i = 0;
  $('#tour').hidden = false;
  drawTour();
  document.addEventListener('keydown', tourKeys, true);
  window.addEventListener('resize', drawTour);
}

function endTour(skipAll) {
  if (!TR.part) return;
  markTour(TR.part);
  if (skipAll) { markTour('start'); markTour('work'); }
  TR.part = null;
  $('#tour').hidden = true;
  document.removeEventListener('keydown', tourKeys, true);
  window.removeEventListener('resize', drawTour);
}

function drawTour() {
  if (!TR.part) return;
  const steps = TOUR[TR.part], st = steps[TR.i];
  $('#tour-step').textContent = `${TR.i + 1} of ${steps.length}`;
  $('#tour-title').textContent = st.title;
  $('#tour-body').textContent = st.body;
  $('#tour-back').hidden = TR.i === 0;
  $('#tour-next').textContent = TR.i === steps.length - 1 ? 'Done' : 'Next';
  $('#tour-skip').hidden = TR.i === steps.length - 1;

  const el = document.querySelector(`[data-tour="${st.at}"]`);
  const r = el && el.offsetParent !== null ? el.getBoundingClientRect() : null;
  const hole = $('#tour-hole'), card = $('#tour-card');
  const W = window.innerWidth, H = window.innerHeight, pad = 6, gap = 12;
  card.style.visibility = 'hidden';
  card.style.left = '0px'; card.style.top = '0px';
  const cw = card.offsetWidth, ch = card.offsetHeight;
  let x, y;
  if (r && r.width && r.height) {
    const h = { left: Math.max(4, r.left - pad), top: Math.max(4, r.top - pad) };
    h.width = Math.min(W - 4, r.right + pad) - h.left;
    h.height = Math.min(H - 4, r.bottom + pad) - h.top;
    Object.assign(hole.style, { left: h.left + 'px', top: h.top + 'px', width: h.width + 'px', height: h.height + 'px' });
    hole.classList.remove('none');
    // Below, above, right of, left of the spotlight: the first that fits.
    const below = h.top + h.height + gap, above = h.top - gap - ch, right = h.left + h.width + gap, left = h.left - gap - cw;
    if (below + ch <= H - 8) { x = h.left; y = below; }
    else if (above >= 8) { x = h.left; y = above; }
    else if (right + cw <= W - 8) { x = right; y = h.top; }
    else if (left >= 8) { x = left; y = h.top; }
    else { x = (W - cw) / 2; y = (H - ch) / 2; }
  } else {
    Object.assign(hole.style, { left: W / 2 + 'px', top: H / 2 + 'px', width: '0px', height: '0px' });
    hole.classList.add('none');
    x = (W - cw) / 2; y = (H - ch) / 2;
  }
  card.style.left = Math.round(Math.min(Math.max(8, x), W - cw - 8)) + 'px';
  card.style.top = Math.round(Math.min(Math.max(8, y), H - ch - 8)) + 'px';
  card.style.visibility = '';
  $('#tour-next').focus();
}

function tourStep(d) {
  if (!TR.part) return;
  const n = TR.i + d;
  if (n < 0) return;
  if (n >= TOUR[TR.part].length) { endTour(false); return; }
  TR.i = n;
  drawTour();
}

// While the tour is up it owns the keyboard: arrows move, Esc skips, Tab stays on the card.
function tourKeys(e) {
  if (!TR.part) return;
  if (e.key === 'Escape') { e.preventDefault(); e.stopImmediatePropagation(); endTour(true); }
  else if (e.key === 'ArrowRight') { e.preventDefault(); e.stopImmediatePropagation(); tourStep(+1); }
  else if (e.key === 'ArrowLeft') { e.preventDefault(); e.stopImmediatePropagation(); tourStep(-1); }
  else if (e.key === 'Tab') {
    const btns = Array.from($('#tour-card').querySelectorAll('button')).filter((b) => !b.hidden);
    const k = btns.indexOf(document.activeElement);
    e.preventDefault(); e.stopImmediatePropagation();
    btns[(k + (e.shiftKey ? -1 : 1) + btns.length) % btns.length]?.focus();
  } else {
    // Enter and Space still press the focused button; nothing reaches the window's own shortcuts.
    e.stopImmediatePropagation();
  }
}

// Help › Getting-started tour: the part for the screen you're on, and the
// workspace part again on the next file you open.
function replayTour() {
  const t = tourDone();
  t.work = false;
  if (!S.file) t.start = false;
  store.set('tour', t);
  startTour(S.file ? 'work' : 'start');
}

function maybeTour(part, tries = 0) {
  if (tourDone()[part] || TR.part) return;
  if (busyScreen()) { if (tries < 40) setTimeout(() => maybeTour(part, tries + 1), 1500); return; }
  startTour(part);
}

// ------------------------------------------------------------ wiring
// Actions app.js's act() hands over (data-act buttons and menu items).
function onboardAct(a) {
  if (a === 'tour') replayTour();
  else if (a === 'updates-check') checkUpdates(true);
  else if (a === 'whatsnew') openWhatsNew();
  else if (a === 'whatsnew-close') $('#whatsnew').hidden = true;
  else if (a === 'update-open') { $('#whatsnew').hidden = true; openRelease(); }
  else if (a === 'update-skip') { if (UPD.latest) store.set('update.skip', UPD.latest.version); $('#update-bar').hidden = true; }
  else if (a === 'update-hide') $('#update-bar').hidden = true;
  else return false;
  return true;
}

function wireOnboard() {
  $('#tour-next').onclick = () => tourStep(+1);
  $('#tour-back').onclick = () => tourStep(-1);
  $('#tour-skip').onclick = () => endTour(true);
  $('#set-check-now').onclick = () => checkUpdates(true);

  // First launch: a short tour of the Start screen; the first file opened gets
  // the workspace part. Someone who has used rekit before (recent files) isn't
  // interrupted; Help › Getting-started tour is always there.
  if (!store.get('tour', null) && store.get('recent', []).length) store.set('tour', { start: true, work: true });
  window.addEventListener('rekit:file-opened', () => setTimeout(() => maybeTour('work'), 300));
  if (!S.file) setTimeout(() => maybeTour('start'), 600);

  // Quietly, a few seconds after start, so it never slows the window down.
  appInfo().then(() => setTimeout(() => checkUpdates(false), 3000));
}

wireOnboard();
