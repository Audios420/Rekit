'use strict';
// rekit-web sign-in: send the password, get a session cookie, go to the window.
document.getElementById('login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const go = document.getElementById('go');
  const msg = document.getElementById('msg');
  go.disabled = true;
  msg.textContent = '';
  try {
    const r = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Rekit': '1' },
      body: JSON.stringify({ password: document.getElementById('password').value }),
      credentials: 'same-origin',
    });
    if (r.ok) { location.href = '/'; return; }
    let j = {};
    try { j = await r.json(); } catch { /* not JSON */ }
    msg.textContent = j.error || `Sign-in failed (HTTP ${r.status}).`;
  } catch {
    msg.textContent = "Couldn't reach the rekit server.";
  } finally {
    go.disabled = false;
  }
});
