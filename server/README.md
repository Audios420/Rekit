# rekit on your own server (a VPS)

This folder turns rekit into a website you open in any browser: the same
window as the desktop app (Start, Workspace, Automatic, Recover, Explain,
graphs, the live log), running on a Linux server you rent, behind a password
and HTTPS.

- **What runs where.** Your files are uploaded to *your* server and rekit
  works on them there. Nothing goes anywhere else, except the AI features, with
  your own key as in the app: Explain sends one function to Anthropic when you
  click it, and Clean up / Make it build send the source folder you pick. Those
  two run on the server as jobs, so they keep going when you close the tab; Runs
  shows each one's log and what it has cost so far against its spend cap.
- **What's different from the desktop app.** "Open" uploads the file. "Open
  folder" downloads the folder as a .zip. Tool paths (Ghidra, ILSpy) are set
  up on the server, not in Settings. Closing the browser tab stops any
  decompile or export still running.
- **What's included.** rekit, its built-in C decompiler, ILSpy (.NET → C#),
  Vineflower (Java), pycdc (Python), UPX, and for Android apps jadx (APK →
  Java / Android Studio project), apktool (smali, resources) and hermes-dec
  (React Native Hermes bundles). Full Ghidra isn't included (it's
  over 1 GB); the built-in decompiler covers native code without it.

## The quick way: one paste (works from a phone)

On a fresh **Ubuntu 24.04** VPS (a KVM plan with at least 2 GB of memory), open the
server's terminal as root. On Hostinger that's **hPanel › VPS › Manage › Browser
terminal**, which works on a phone. Point your domain at the server first (step 2
below; in Cloudflare, set the record to **DNS only**, the grey cloud), then paste,
with your domain:

```
curl -fsSL https://raw.githubusercontent.com/Audios420/Rekit/main/server/vps-setup.sh | bash -s -- --domain rekit.yourdomain.com
```

It updates Ubuntu, turns on the firewall (SSH, 80, 443), waits for the domain to
reach the server, then runs `deploy.sh`: Docker, HTTPS, nightly updates, and a random
password it shows at the end (`rekit-password` shows it again). It also installs
Claude Code on the server. Then, in the same terminal:

1. `claude` signs in Claude Code for you (open the link it prints, sign in, paste the
   code back).
2. `rekit-claude-login` signs in Rekit's own **Claude Code** agent the same way.
3. In the site: **Settings › AI › Agents › Add agent › Claude Code**, move it to the
   top, press **Test**. Clean up and Make it build now run on your Claude plan, with
   no API key.

The steps below do the same by hand.

## Set it up (about 30 minutes)

You need a domain name (or a subdomain of one you own) and a credit card for
the server. Everything below is typed into the server's terminal; you can
copy and paste each line.

### 1. Rent a server

Any VPS provider works (Hetzner, DigitalOcean, Vultr, Linode, OVH...). Pick:

- **Ubuntu 24.04**
- **at least 2 GB of memory** (4 GB if you'll decompile big games), 25 GB disk
- about $5 to $12 a month

The provider shows you the server's **IP address** (like `203.0.113.10`) and a
root password or SSH key.

### 2. Point your domain at it

In your domain registrar's DNS settings, add an **A record**:

| Type | Name | Value |
| --- | --- | --- |
| A | `rekit` | your server's IP address |

That makes `rekit.yourdomain.com` lead to your server. It can take a few
minutes to an hour to start working.

### 3. Connect to the server

On Windows, open **PowerShell** (on a Mac, **Terminal**) and type, with your IP:

```
ssh root@203.0.113.10
```

Answer `yes` the first time, then enter the root password. You're now typing
on the server.

### 4. Install Docker and open the web ports

```
curl -fsSL https://get.docker.com | sh
ufw allow OpenSSH
ufw allow 80
ufw allow 443
ufw --force enable
```

### 5. Get rekit and fill in your settings

```
git clone https://github.com/Audios420/Rekit.git
cd Rekit/server
cp .env.example .env
openssl rand -base64 18
```

The last line prints a random password; copy it. Now edit the settings:

```
nano .env
```

Set `REKIT_DOMAIN` to your domain (for example `rekit.yourdomain.com`) and
paste the password after `REKIT_PASSWORD=`. Avoid the `$` character in the
password. Save with **Ctrl O**, **Enter**, then leave with **Ctrl X**.

### 6. Start it

```
docker compose up -d --build
```

The first time takes 10 to 20 minutes (it builds rekit and its decompiler).
When it finishes, open **https://rekit.yourdomain.com** and sign in with
your password. The padlock in the address bar means HTTPS is working; Caddy
got the certificate by itself and renews it.

## Use rekit from Claude (custom connector)

You can add your rekit site to Claude as a connector. Claude (claude.ai, the Claude
desktop and mobile apps, and Claude Code) can then use rekit itself, on your own Claude
plan: list your uploads, identify a program, read and decompile functions, rename and
comment them, recover or export source, read and edit the recovered source, run the
build check, and (if you ask) start rekit's own Clean up / Make it build run.

1. In the site, open **Settings › Claude connector** and press **Copy**. The address is
   `https://YOUR.DOMAIN/mcp`.
2. In Claude, open **Settings › Connectors**, choose **Add custom connector**, name it
   `rekit` and paste the address. Leave the advanced OAuth settings empty.
3. Press **Connect**. Claude opens a rekit page that says who is asking and where the
   approval goes (`claude.ai`); type rekit's password and press **Allow**.
4. In a chat, turn the rekit connector on and ask, for example: *"Use rekit: what's in my
   files? Recover the source of game.exe, then rename the functions in the level loader."*

For Claude Code: `claude mcp add --transport http rekit https://YOUR.DOMAIN/mcp`, then
`/mcp` to sign in the same way.

Good to know:

- Claude signs in with OAuth (it registers itself, then you approve with the password).
  Only Claude's own return addresses are accepted. Access lasts an hour and renews
  itself for up to 30 days of not being used; **Settings › Claude connector** lists what's
  connected, with **Disconnect**. Changing `REKIT_PASSWORD` disconnects everything.
- The connector reaches only rekit's data folder (uploads, results, runs), like the site.
  Upload programs on the site first; Claude can't send files to rekit.
- Edits from Claude change the folder they're made in; Claude is told to copy it first
  (`rekit_source_copy`). Build files can't be changed.
- `rekit_ai_run` spends from the API keys in Settings › AI, up to the cap it's given.
- Long work (recover, export) runs as a job: Claude starts it and checks on it, and it
  also shows under **Runs**.
- The sign-in uses the address you reached the site at (Caddy tells rekit it's HTTPS).
  If the address in Settings is wrong, set `REKIT_PUBLIC_URL=https://YOUR.DOMAIN` in
  `.env`. `REKIT_MCP=0` turns the connector off.
- **Behind a Discord (or other) login in front of rekit:** Claude's servers can't get
  through that login, so let these paths past it in `Caddyfile.local` (they have their
  own sign-in): `/mcp`, `/.well-known/oauth-protected-resource*`,
  `/.well-known/oauth-authorization-server`, `/oauth/register`, `/oauth/token`,
  `/oauth/revoke`. Keep `/oauth/authorize` (the approval page you see) behind it if you
  like. See [README-FOR-AI-AGENT.md](README-FOR-AI-AGENT.md#adding-a-login-in-front-eg-discord).

## AI agents and handoff

**Settings › AI › Agents** lists the AI models rekit uses for Explain, Clean up and Make
it build, in the order it tries them. The first is Claude through your Anthropic API key;
add more with **Add agent**: another Claude model, OpenAI, OpenRouter, any
OpenAI-compatible service, or a local model (Ollama, LM Studio). For each one: its model
name, its address, its key (stored on the server, never shown again), its own spend cap
per run, and its price per million tokens if rekit doesn't know it. **Test** sends it a
one-line question.

When the agent doing a run runs out (no credit, quota or rate limit, its own cap, or an
error it doesn't recover from), rekit pauses, writes `HANDOFF.md` in the working copy
(what's done, the latest build check, what the agent said, what's left), and carries on
with the next agent from there. If every agent runs out, the run stops with the handoff
saved; add an agent or wait for a limit to reset, then press **Resume**. The run's
spend cap covers all agents together, and `AI_REPORT.md` shows what each one did and spent.

A local model on the server itself is reached from the rekit container at
`http://host.docker.internal:11434/v1` (Ollama); add
`extra_hosts: ["host.docker.internal:host-gateway"]` to the rekit service in
`docker-compose.override.yml`.

### Claude Code on your Claude plan

The **Claude Code** agent runs the Claude Code CLI inside the Rekit container
(`claude -p`), signed in to your own Claude account, so Clean up and Make it build use
your plan's usage instead of an API key. Sign it in once with
`sudo server/claude-login.sh` (`status` and `logout` work too); the sign-in is kept in
the data volume, so it survives updates. In the agent dialog its cost shows as $0; the
run's log says roughly what the same work would cost at API prices.

It works differently from the API agents: Claude Code uses its own tools in the copy.
It can edit files there and run the compilers (gcc, clang, make, cmake, dotnet build,
javac, `python3 -m py_compile`) and a few read-only commands; anything else is refused.
rekit still runs its own build check before and after, and in Make it build hands the
remaining errors back to Claude Code for up to 4 rounds. If Claude Code stops (not
signed in, the plan's usage limit), rekit hands off to the next agent as usual.

## Updates

Rekit keeps itself up to date. Every night it checks GitHub, and when there's a newer
version it builds it while the site keeps working, then restarts. You stay signed in, but a
run that's still going at that moment is stopped (Runs shows it as interrupted).
If the new version doesn't build or start, it stays on the one it had. In the site, the
**Settings › Updates** section shows which version you have, and **Check now** /
**Update now** do it right away.

This is set up by `deploy.sh` (see [README-FOR-AI-AGENT.md](README-FOR-AI-AGENT.md));
it runs `update.sh` from a systemd timer on the server, outside the website, so the
website never gets control of Docker. If you followed the manual steps below instead, run
`sudo ./deploy.sh --domain your.domain` once to turn updates on.

## Everyday things

| To... | Type (in `Rekit/server`) |
| --- | --- |
| update to the newest rekit now | `sudo ./update.sh --apply` (or Update now in Settings) |
| see what it's doing | `docker compose logs -f rekit` |
| stop it | `docker compose down` |
| start it again | `docker compose up -d` |
| change the password | edit `.env`, then `docker compose up -d` |
| see or delete what's stored | **Files** (top right in the site) |
| free up all disk space (deletes every upload and result) | `docker compose exec rekit sh -c 'rm -rf /data/files/* /data/out/* /data/runs/*'` |

Your uploads, results, renames and the saved API key live in a Docker volume
(`server_rekit-data`), so they survive updates and restarts. Folders nobody has touched
for 30 days are deleted on their own (`REKIT_KEEP_DAYS`).

**Runs keep going when you close the tab.** Decompiles, source exports, Recover and
Automatic run on the server. Close the tab or lose your connection, and they carry on;
when you come back, **Runs** (top right) shows them with their progress, log and
results. **Files** (top right) lists what's stored, with Open, Download and Delete.

**If the site doesn't load:** check that the domain points at the server
(`ping rekit.yourdomain.com` shows its IP), that ports 80 and 443 are open in
the provider's firewall too, and look at `docker compose logs caddy`.

## Security

- Every page and API call needs the password. After 5 wrong passwords from one
  address, sign-in from it is locked for 15 minutes. Sessions last 7 days
  and survive restarts and updates (the server keeps only a hash of each);
  changing the password signs everyone out. **Sign out** (top right) ends yours.
- The sign-in cookie is HTTPS-only and can't be read by scripts or sent by
  other websites. The pages allow scripts only from your server.
- rekit-web only runs rekit's own analysis commands, and only on files in its
  data folder. Uploaded programs are analyzed, never run.
- API keys (Settings › AI) are stored on the server, readable only
  by rekit, and never sent back to the browser. You can instead put the Anthropic
  key in `.env` as `ANTHROPIC_API_KEY`.
- The Claude connector (`/mcp`) needs an OAuth token that only someone who knows
  the password can approve; wrong passwords on its approval page count toward the
  same lockout. Only hashes of its tokens are stored.
- rekit-web itself isn't reachable from the internet; only Caddy (HTTPS) is.
- Use a long random password, and keep the server updated
  (`apt update && apt upgrade` now and then).

## Settings

In `.env`:

| Setting | Meaning | Default |
| --- | --- | --- |
| `REKIT_DOMAIN` | the address Caddy gets a certificate for | (required) |
| `REKIT_PASSWORD` | the sign-in password, at least 10 characters | (required) |
| `ANTHROPIC_API_KEY` | the key for Explain, Clean up and Make it build, if you'd rather not paste it in Settings | none |
| `REKIT_MAX_UPLOAD_MB` | biggest upload | 2048 |
| `REKIT_MAX_JOBS` | rekit runs at once; the rest wait their turn | 2 |
| `REKIT_KEEP_DAYS` | delete uploads and results untouched this many days (0 = never) | 30 |
| `REKIT_PUBLIC_URL` | the site's address, for the Claude connector's sign-in, if the one worked out from the request is wrong | from the request |
| `REKIT_MCP` | `0` turns the Claude connector off | on |
| `REKIT_MCP_REDIRECTS` | extra OAuth return addresses to allow, comma-separated (Claude's are built in) | none |

## Without a domain

You can skip Caddy and reach rekit through an encrypted SSH tunnel from your
own computer. In `docker-compose.yml`, delete the `caddy` service and, under
`rekit`, replace `expose: ["8080"]` with:

```yaml
    ports:
      - "127.0.0.1:8080:8080"
```

Start it with `REKIT_DOMAIN=none docker compose up -d --build`. Then, on your
computer, run `ssh -L 8080:localhost:8080 root@203.0.113.10` and open
http://localhost:8080 while that window stays open.

## Without Docker

rekit-web is one program. Build it next to rekit and the decompiler:

```
cargo build --release --features disasm
cargo build --release --manifest-path engine/Cargo.toml
cargo build --release --manifest-path server/Cargo.toml
REKIT_PASSWORD='a long password' \
REKIT_BIN=target/release/rekit \
REKIT_DECOMP=engine/target/release/rekit-decomp REKIT_SPECS=engine/specs \
  server/target/release/rekit-web
```

It listens on http://127.0.0.1:8080 and keeps its files in `./rekit-data`.
Put an HTTPS reverse proxy in front of it (with `REKIT_TRUST_PROXY=1`) before
opening it to the internet. `rekit-web --help` lists every setting.

## How it works

`rekit-web` (Rust, in `src/`) serves the desktop window's own files from
`desktop/ui/`, plus `web/web.js`, which stands in for the desktop app's Rust
side: the window's commands become calls to `/api/invoke/...`, progress
streams back line by line, file pickers and drag-and-drop upload, and "open
folder" downloads a .zip. The AI code is shared with the desktop app
(`desktop/src/ai_core.rs` for Explain, `desktop/src/agent_core.rs` for Clean up
and Make it build). The image has gcc, the .NET SDK, a JDK and Python, so
Make it build can check C, C#, Java and Python projects. `cargo test` in this folder checks the sign-in,
the path rules, uploads, downloads and the key handling.
