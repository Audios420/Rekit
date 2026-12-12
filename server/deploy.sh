#!/usr/bin/env bash
# Deploy Rekit's web version on this Linux server (Ubuntu/Debian), with Docker.
#
#   sudo server/deploy.sh --domain rekit.example.com            # Caddy gets HTTPS for the domain
#   sudo server/deploy.sh --domain rekit.example.com --no-caddy # an existing web server does HTTPS;
#                                                                # rekit listens on 127.0.0.1:8080
# Options:
#   --domain NAME       required: the (sub)domain people will open
#   --password PW       sign-in password (default: keep the one in .env, or make a random one)
#   --no-caddy          don't run Caddy; publish rekit on 127.0.0.1:8080 for your own proxy
#   --skip-dns-check    don't stop when the domain doesn't point at this server yet
#   --no-auto-update    don't update every night (the "Update now" button still works)
#
# It also sets up updates: update.sh, run by systemd every night and when someone
# presses "Check now" / "Update now" in the site's Settings.
# Safe to run again: it keeps the password and data.
set -euo pipefail

SRV="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$SRV")"
UPSTREAM="https://github.com/Audios420/Rekit.git"
DOMAIN="" PASSWORD="" CADDY=1 DNS_CHECK=1 AUTO=""

say()  { printf '\n==> %s\n' "$*"; }
warn() { printf '\n!!  %s\n' "$*" >&2; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --password) PASSWORD="${2:-}"; shift 2 ;;
    --no-caddy) CADDY=0; shift ;;
    --skip-dns-check) DNS_CHECK=0; shift ;;
    --no-auto-update) AUTO=0; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[ -n "$DOMAIN" ] || die "--domain is required, e.g. --domain rekit.example.com"
[[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$DOMAIN" == *.* ]] || die "'$DOMAIN' doesn't look like a domain name"
[ "$(id -u)" = 0 ] || die "run as root (sudo ./deploy.sh ...)"
[ -f "$SRV/docker-compose.yml" ] || die "can't find $SRV/docker-compose.yml; run the deploy.sh inside Rekit's server/ folder"
if [ -n "$PASSWORD" ]; then
  [ "${#PASSWORD}" -ge 10 ] || die "--password must be at least 10 characters"
  case "$PASSWORD" in *'$'*|*'"'*|*"'"*|*' '*|*'\'*) die "--password can't contain \$, quotes, spaces or backslashes" ;; esac
fi

# ------------------------------------------------------------ memory
say "Checking memory"
MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
SWAP_MB=$(awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo)
echo "memory ${MEM_MB} MB, swap ${SWAP_MB} MB"
# The build (Rust with LTO, Ghidra's C++ decompiler) needs about 3 GB.
if [ $((MEM_MB + SWAP_MB)) -lt 3500 ] && [ ! -f /swapfile-rekit ]; then
  say "Adding a 3 GB swap file (/swapfile-rekit) so the build doesn't run out of memory"
  if fallocate -l 3G /swapfile-rekit 2>/dev/null || dd if=/dev/zero of=/swapfile-rekit bs=1M count=3072 status=none; then
    chmod 600 /swapfile-rekit && mkswap /swapfile-rekit >/dev/null && swapon /swapfile-rekit \
      && { grep -q swapfile-rekit /etc/fstab || echo '/swapfile-rekit none swap sw 0 0' >> /etc/fstab; } \
      || warn "could not turn on swap (some VPS types don't allow it); the build may fail on small servers"
  else
    warn "could not create a swap file; the build may fail on small servers"
  fi
fi
FREE_GB=$(df -Pk /var/lib 2>/dev/null | awk 'NR==2 {print int($4/1048576)}')
[ "${FREE_GB:-99}" -ge 6 ] || warn "only ${FREE_GB} GB free disk; the build needs about 6 GB"

# ------------------------------------------------------------ docker
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  say "Installing Docker"
  command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl; }
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null 2>&1 || die "Docker is installed but not running (try: systemctl start docker). Some container-based VPS types (OpenVZ/LXC) can't run Docker; then you need a KVM VPS."
echo "$(docker --version), $(docker compose version | head -1)"

# ------------------------------------------------------------ git (for updates)
if ! command -v git >/dev/null || ! command -v flock >/dev/null; then
  say "Installing git"
  apt-get update -qq && apt-get install -y -qq git util-linux >/dev/null
fi
if [ ! -d "$REPO/.git" ]; then
  say "Linking this copy of Rekit to GitHub, so it can update itself"
  git -C "$REPO" init -q && git -C "$REPO" remote add origin "$UPSTREAM"
  # Only records which version this is; the files here stay as they are.
  if git -C "$REPO" fetch -q --depth 1 origin main; then
    git -C "$REPO" reset -q --mixed FETCH_HEAD
  else
    warn "couldn't reach GitHub; updates will start working once it can"
  fi
fi

# ------------------------------------------------------------ ports
if [ "$CADDY" = 1 ]; then
  say "Checking ports 80 and 443"
  BUSY=$(ss -ltnpH '( sport = :80 or sport = :443 )' 2>/dev/null | grep -v -e docker-proxy -e '"caddy"' || true)
  if [ -n "$BUSY" ]; then
    echo "$BUSY"
    die "another program (above) already uses port 80 or 443, usually nginx, Apache or a hosting panel.
Either stop it, or run again with --no-caddy and point that web server at http://127.0.0.1:8080
(see README-FOR-AI-AGENT.md, 'Behind an existing web server')."
  fi
fi

# ------------------------------------------------------------ DNS
say "Checking that $DOMAIN points at this server"
MYIP=$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 10 https://ifconfig.me 2>/dev/null || true)
DNSIP=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}' || true)
echo "this server: ${MYIP:-unknown}   $DOMAIN: ${DNSIP:-not found}"
if [ "$CADDY" = 1 ] && [ "$DNS_CHECK" = 1 ] && { [ -z "$DNSIP" ] || { [ -n "$MYIP" ] && [ "$DNSIP" != "$MYIP" ]; }; }; then
  die "$DOMAIN doesn't point at this server yet. Add a DNS A record: name '${DOMAIN%%.*}' (or the full name), value ${MYIP:-<the server IP>}.
Wait until 'getent ahostsv4 $DOMAIN' shows that IP, then run this again (or pass --skip-dns-check if a CDN/proxy is in front)."
fi

# ------------------------------------------------------------ firewall
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then
  say "Opening ports 80 and 443 in ufw"
  ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ufw allow 443/udp >/dev/null
fi

# ------------------------------------------------------------ settings
say "Writing $SRV/.env"
cd "$SRV"
NEW_PW=0
if [ -z "$PASSWORD" ] && [ -f .env ]; then
  PASSWORD=$(sed -n 's/^REKIT_PASSWORD=//p' .env | head -1)
fi
if [ -z "$PASSWORD" ] || [ "${#PASSWORD}" -lt 10 ]; then
  PASSWORD=$(openssl rand -base64 24 2>/dev/null | tr -d '/+=\n' | cut -c1-24)
  [ "${#PASSWORD}" -ge 10 ] || PASSWORD=$(head -c 64 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-24)
  NEW_PW=1
fi
KEEP_KEY=$( [ -f .env ] && sed -n 's/^ANTHROPIC_API_KEY=//p' .env | head -1 || true)
[ -n "$AUTO" ] || AUTO=$( [ -f .env ] && sed -n 's/^REKIT_AUTO_UPDATE=//p' .env | head -1 || true)
[ "$AUTO" = 0 ] || AUTO=1
umask 077
cat > .env <<EOF
REKIT_DOMAIN=$DOMAIN
REKIT_PASSWORD=$PASSWORD
ANTHROPIC_API_KEY=${KEEP_KEY}
REKIT_MAX_UPLOAD_MB=2048
REKIT_MAX_JOBS=2
# 1 = update every night when GitHub's main branch has a newer version (update.sh)
REKIT_AUTO_UPDATE=$AUTO
# 1 = no Caddy; rekit on 127.0.0.1:8080 behind your own HTTPS web server
REKIT_NO_CADDY=$([ "$CADDY" = 1 ] && echo 0 || echo 1)
EOF
chmod 600 .env
umask 022

# ------------------------------------------------------------ updates
say "Setting up updates (nightly, and the buttons in Settings)"
chmod +x "$SRV/update.sh"
"$SRV/update.sh" --check || warn "the first update check failed (see $SRV/updates/update.log); it will retry"
cat > /etc/systemd/system/rekit-update.service <<UNIT
[Unit]
Description=Rekit nightly update
After=docker.service network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=$SRV/update.sh --nightly
UNIT
cat > /etc/systemd/system/rekit-update.timer <<UNIT
[Unit]
Description=Update Rekit every night
[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=30min
Persistent=true
[Install]
WantedBy=timers.target
UNIT
cat > /etc/systemd/system/rekit-update-request.service <<UNIT
[Unit]
Description=Rekit update requested from the website
After=docker.service
[Service]
Type=oneshot
ExecStart=$SRV/update.sh --requested
UNIT
cat > /etc/systemd/system/rekit-update-request.path <<UNIT
[Unit]
Description=Watch for Check now / Update now from Rekit's website
[Path]
PathExists=$SRV/updates/inbox/request
Unit=rekit-update-request.service
[Install]
WantedBy=multi-user.target
UNIT
if systemctl daemon-reload 2>/dev/null && systemctl enable --now rekit-update.timer rekit-update-request.path >/dev/null 2>&1; then
  echo "nightly timer and Settings buttons are on"
else
  warn "couldn't turn on the update timer (no systemd?); update by hand with $SRV/update.sh --apply"
fi

# ------------------------------------------------------------ build and start
COMPOSE=(docker compose)
if [ "$CADDY" = 1 ]; then
  SERVICES=()
else
  COMPOSE+=(-f docker-compose.yml -f docker-compose.local.yml)
  # Named files turn off compose's automatic override file, so add it back.
  [ -f docker-compose.override.yml ] && COMPOSE+=(-f docker-compose.override.yml)
  SERVICES=(rekit)
  docker compose stop caddy >/dev/null 2>&1 || true
fi
say "Building and starting (the first build takes 10 to 25 minutes)"
"${COMPOSE[@]}" up -d --build "${SERVICES[@]}"

# ------------------------------------------------------------ verify
say "Waiting for Rekit to answer"
ok=0
for _ in $(seq 1 60); do
  if "${COMPOSE[@]}" exec -T rekit bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && head -1 <&3' 2>/dev/null | grep -q 200; then ok=1; break; fi
  sleep 3
done
[ "$ok" = 1 ] || { "${COMPOSE[@]}" logs --tail 50 rekit; die "rekit-web didn't start (logs above)"; }
echo "rekit-web is running"

URL="https://$DOMAIN/"
if [ "$CADDY" = 1 ]; then
  say "Waiting for the HTTPS certificate (up to 3 minutes)"
  ok=0
  for _ in $(seq 1 36); do
    if curl -fsS --max-time 10 -o /dev/null "https://$DOMAIN/login" 2>/dev/null; then ok=1; break; fi
    sleep 5
  done
  if [ "$ok" = 1 ]; then echo "https://$DOMAIN/login answers with a valid certificate"
  else
    "${COMPOSE[@]}" logs --tail 40 caddy
    warn "HTTPS isn't answering yet. Usual causes: DNS not pointing here yet, ports 80/443 closed in the provider's firewall. Caddy keeps retrying; check again with: curl -I https://$DOMAIN/login"
  fi
else
  curl -fsS --max-time 10 -o /dev/null http://127.0.0.1:8080/login && echo "http://127.0.0.1:8080/login answers (put your HTTPS web server in front of it)"
fi

say "Done"
echo "Address:  $URL"
if [ "$NEW_PW" = 1 ]; then
  echo "Password: $PASSWORD"
  echo "(new; save it in a password manager. It is also in $SRV/.env, readable only by root)"
else
  echo "Password: unchanged (see REKIT_PASSWORD in $SRV/.env)"
fi
if [ "$AUTO" = 1 ]; then echo "Updates:  every night, and Settings > Updates > Update now on the site"
else echo "Updates:  Settings > Updates > Update now on the site (nightly updates are off)"; fi
echo "By hand:  $SRV/update.sh --apply"
