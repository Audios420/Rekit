# Deploying Rekit's web version: instructions for the AI agent that manages this VPS

You are deploying **Rekit** (a reverse-engineering toolkit) as a password-protected
website on this Linux VPS, for its owner. Everything needed is in this folder:

```
rekit-vps-deploy/
  README-FOR-AI-AGENT.md   this file (also at rekit/server/README-FOR-AI-AGENT.md)
  rekit/                   Rekit's full source (github.com/Audios420/Rekit, main branch)
    server/deploy.sh       does every step below; safe to run again
    server/update.sh       the updater (nightly, and the Update now button)
    server/                the web server, Dockerfile, docker-compose.yml, Caddyfile
    server/README.md       the human-oriented guide (same steps, more background)
```

If you only have the GitHub repository, `git clone https://github.com/Audios420/Rekit.git`
gives you the same `server/` folder.

What gets deployed: two Docker containers.

- **rekit**: `rekit-web` on port 8080 inside Docker's network only. It serves the Rekit
  window in the browser, requires a password, and runs Rekit's analysis tools on uploaded
  files. Data (uploads, results, the saved Anthropic key) lives in the Docker volume
  `server_rekit-data` (or `<folder>_rekit-data`), mounted at `/data`.
- **caddy**: public HTTPS on ports 80/443 for the owner's domain. It gets and renews a
  Let's Encrypt certificate by itself and proxies to `rekit:8080`.

## What you need from the owner

1. **The domain** for Rekit, e.g. `rekit.theirdomain.com`. Ask them if you don't know it.
2. A **DNS A record** for that domain pointing at this VPS's public IPv4 address. If you
   manage their DNS, add it; otherwise tell them exactly what to add (type A, name = the
   subdomain part, value = this server's IP) and wait until `getent ahostsv4 DOMAIN`
   shows the IP.
3. Nothing else. `deploy.sh` generates the sign-in password. Do not invent, reuse or ask
   for any other credential.

## Requirements (check first)

- Ubuntu 22.04/24.04 or Debian 12, x86_64, **root** (or sudo), a **KVM** VPS (OpenVZ/LXC
  containers usually can't run Docker).
- **2 GB RAM minimum** (4 GB better). The first build needs about 3 GB of memory:
  `deploy.sh` adds a 3 GB swap file `/swapfile-rekit` automatically when RAM + swap is less.
- **~8 GB free disk** (the image is about 650 MB; the build cache needs more).
- Outbound internet (Docker Hub, mcr.microsoft.com, github.com, crates.io, nuget.org,
  Ubuntu mirrors) during the build.
- Ports **80 and 443 free** and open in the provider's firewall/security group. If nginx,
  Apache or a hosting panel already uses them, see "Behind an existing web server".

## Steps

Copy the folder to the server (e.g. `/opt/rekit-vps-deploy`) and run, as root:

```bash
cd /opt/rekit-vps-deploy/rekit/server
chmod +x deploy.sh update.sh
./deploy.sh --domain rekit.theirdomain.com
```

Keep the folder where it is afterwards: the updater runs from it.

It will, in order: check memory and add swap if needed, install Docker if missing (via
get.docker.com), refuse to continue if ports 80/443 are taken, check that the domain
resolves to this server, open 80/443 in ufw if ufw is active (it never enables ufw),
write `server/.env` (mode 600) with the domain and a random 24-character password,
link the folder to GitHub and install the update timer (see "Updates"), build the image and start both containers (**10 to 25 minutes the first time**; let it
finish, don't interrupt it), then wait until `/healthz` answers and until
`https://DOMAIN/login` answers with a valid certificate.

At the end it prints the address and the **password, once**. Give both to the owner and
tell them to save the password in a password manager. Don't put the password anywhere
else (logs, chat summaries kept by other systems, files outside `.env`).

Options: `--no-auto-update` to turn off nightly updates, `--password PW` to set a specific password (10+ characters, no `$`, quotes,
spaces or backslashes), `--no-caddy` (see below), `--skip-dns-check` (when a CDN such as
Cloudflare proxies the domain, so DNS shows the CDN's IP; then set Cloudflare SSL mode to
"Full"). Cloudflare drops any request that hasn't started answering after 100 seconds
("HTTP 524"); rekit-web is built for that: long runs (Recover, Export source, Decompile,
Automatic, Clean up) start as jobs that the page follows with short requests, and other slow
answers send a space every 15 seconds while they work. Nothing to set up.

## Verify

```bash
cd /opt/rekit-vps-deploy/rekit/server
docker compose ps                          # rekit and caddy both "running"
docker compose logs --tail 50 rekit        # "rekit-web 0.9.0 on http://0.0.0.0:8080/"
curl -sI https://DOMAIN/login | head -1    # HTTP/2 200
curl -s -o /dev/null -w '%{http_code}\n' https://DOMAIN/   # 303 (redirect to sign-in)
```

Then the owner opens `https://DOMAIN/`, signs in, and opens a program to check it works.

## Behind an existing web server (ports 80/443 already in use)

If the VPS already runs nginx/Apache/a panel that owns 80/443, don't stop it without the
owner's OK. Instead:

```bash
./deploy.sh --domain rekit.theirdomain.com --no-caddy
```

This runs only the rekit container, published on `127.0.0.1:8080` (not public). Then add a
site for the domain to the existing web server with HTTPS (e.g. certbot) that proxies to
it. nginx example:

```nginx
server {
    server_name rekit.theirdomain.com;
    client_max_body_size 2048m;           # uploads up to REKIT_MAX_UPLOAD_MB
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # rekit trusts the last entry
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;              # progress lines stream live
        proxy_read_timeout 3600s;         # long decompiles
        proxy_request_buffering off;
    }
    # listen 443 ssl; + certificates: let `certbot --nginx -d rekit.theirdomain.com` add them
}
```

The site must be served over **HTTPS**: the sign-in cookie is marked Secure, so sign-in
won't stick over plain http (except on localhost).

## Your own changes (they must survive updates)

Updates run `git reset --hard` on this folder, so **don't edit tracked files** such as
`docker-compose.yml` or `Caddyfile`; your edits would be lost at the next update. Put
changes in these files instead, which git ignores and every `docker compose` command
(and `update.sh`) picks up:

- `server/docker-compose.override.yml`: extra services, ports, environment, volumes.
- `server/Caddyfile.local`: your own Caddy config. Use it by adding to the override:
  `services: { caddy: { volumes: ["./Caddyfile.local:/etc/caddy/Caddyfile:ro"] } }`
  (the other caddy volumes stay as they are).

## Adding a login in front (e.g. Discord)

You can put an extra sign-in in front of Rekit, such as Discord through
[oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) (provider `discord`, with
the allowed Discord user IDs). Recommended shape, all in the files above:

1. Add an `oauth2-proxy` service in `docker-compose.override.yml` (on the same Docker
   network; not published), with its client ID/secret and cookie secret in `server/.env`
   (mode 600) or a separate env file, never in a tracked file. Redirect URL:
   `https://DOMAIN/oauth2/callback`.
2. In `Caddyfile.local`, keep the `reverse_proxy rekit:8080 { flush_interval -1 }` block
   and add Caddy's `forward_auth` to oauth2-proxy before it (and route `/oauth2/*` to
   oauth2-proxy). That way requests still reach Rekit straight from Caddy, so live
   progress streaming and large uploads keep working.
3. Let the **Claude connector's** paths past the outside login (Claude's servers can't sign
   in to Discord; these paths have their own OAuth sign-in and token check): `/mcp`,
   `/.well-known/oauth-protected-resource*`, `/.well-known/oauth-authorization-server`,
   `/oauth/register`, `/oauth/token`, `/oauth/revoke`. In Caddy, a `@connector path ...`
   matcher with its own `reverse_proxy rekit:8080` placed before the `forward_auth` block
   (inside a `route { }` so the order holds). `/oauth/authorize` is the page the person
   approves on in their browser and can stay behind the login.
4. Leave `/healthz` reachable from inside Docker (the updater checks it from inside the
   container, so it isn't affected by the outside login).

**Keep Rekit's own password on** as a second layer; don't set `REKIT_NO_AUTH` (it only
works on 127.0.0.1 anyway). Rekit's cookie, its `X-Rekit` header check and the lockout
work unchanged behind a forward-auth login. If you proxy through another hop instead of
`forward_auth`, keep `X-Forwarded-For` with the visitor's address as the last entry,
turn off response buffering, and allow uploads up to `REKIT_MAX_UPLOAD_MB`.

## Updates

Rekit updates itself from GitHub (`Audios420/Rekit`, branch `main`). `deploy.sh` sets this up:

- `server/update.sh` does the work, as root on the host. It fetches main, builds the new
  image while the old container keeps serving, restarts, waits for the health check, and
  goes back to the previous version if the build or the health check fails. `.env` and the
  data volume are never touched. It logs to `server/updates/update.log` and writes
  `server/updates/status.json`.
- `rekit-update.timer` runs it every night around 03:30 (server time). With
  `REKIT_AUTO_UPDATE=0` in `.env` (or `--no-auto-update`), it only checks.
- **Check now / Update now** in the site's Settings: the website container writes `check`
  or `update` into `server/updates/inbox/request` (the only host folder it can write;
  `updates/` itself is mounted read-only), and `rekit-update-request.path` starts
  `update.sh --requested`. The container never gets the Docker socket.
- An update restarts Rekit. Sign-ins survive it (stored hashed in the data volume); a run still
  going at that moment is stopped and shows as interrupted under Runs on the site.

By hand: `server/update.sh --check`, `server/update.sh --apply` (`--apply --force` rebuilds
even when nothing changed). Status: `systemctl list-timers rekit-update.timer`,
`cat server/updates/status.json`, `tail server/updates/update.log`.

## Maintenance

| Task | Command (in `rekit/server`) |
| --- | --- |
| status / logs | `docker compose ps`, `docker compose logs -f rekit`, `docker compose logs caddy` |
| restart | `docker compose restart` |
| stop / start | `docker compose down` / `docker compose up -d` |
| change password | edit `REKIT_PASSWORD` in `.env`, then `docker compose up -d` (signs everyone out) |
| set the Anthropic key (Explain, Clean up, Make it build) | owner pastes it in Settings › AI on the site (preferred), or `ANTHROPIC_API_KEY=` in `.env` + `docker compose up -d` |
| add more AI agents (other models, OpenAI-compatible, local) | owner adds them in Settings › AI › Agents; keys stay on the server (`/data/secrets/provider-keys.json`, 600) |
| Claude connector | owner copies the address from Settings › Claude connector into Claude › Settings › Connectors; disconnect there too. `REKIT_MCP=0` in `.env` turns it off |
| update Rekit now | `./update.sh --apply` (or Settings › Updates › Update now on the site) |
| see / delete stored files | owner uses **Files** on the site; folders untouched for `REKIT_KEEP_DAYS` (default 30) are deleted automatically |
| free all disk (deletes every upload and result) | `docker compose exec rekit sh -c 'rm -rf /data/files/* /data/out/* /data/runs/*'` |
| reclaim build cache | `docker builder prune -f` |

With `--no-caddy`, add `-f docker-compose.yml -f docker-compose.local.yml` (plus
`-f docker-compose.override.yml` if you made one) to every `docker compose` command, and
use `up -d rekit` to start only rekit.

## Troubleshooting

- **Build killed / "signal 9" / out of memory**: not enough RAM. Check swap is on
  (`swapon --show`); on 1 GB servers, upgrade to 2 GB+.
- **`toomanyrequests` from Docker Hub**: anonymous pull limit; wait and rerun, or `docker login`.
- **HTTPS doesn't come up**: `docker compose logs caddy`. Usual causes: DNS not pointing
  here yet, ports 80/443 blocked in the provider firewall, or another program on 80/443.
  Caddy retries by itself; no restart needed once fixed.
- **"Too many wrong passwords"**: 5 wrong tries lock that IP for 15 minutes; restarting
  the rekit container clears it (`docker compose restart rekit`).
- **Signed out after a restart**: expected; sessions are kept in memory.
- **A decompile stopped**: closing the browser tab stops runs it started.

## Security notes for you

- Never publish port 8080 publicly; only Caddy (or the owner's HTTPS proxy) should face
  the internet.
- `.env` holds the password: keep it mode 600, never commit or copy it elsewhere.
- rekit-web only runs Rekit's own analysis commands on files inside `/data`; uploaded
  programs are analyzed, never executed.
- Keep the OS updated (`apt update && apt upgrade`) and the image updated as above.
