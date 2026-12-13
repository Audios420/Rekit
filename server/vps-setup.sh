#!/usr/bin/env bash
# One paste to set up Rekit on a fresh Ubuntu VPS (made for a phone: Hostinger's
# browser terminal works). As root:
#
#   curl -fsSL https://raw.githubusercontent.com/Audios420/Rekit/main/server/vps-setup.sh | bash -s -- --domain rekit.example.com
#
# It: updates Ubuntu, turns on the firewall (SSH, 80, 443), waits for the domain to
# point here, gets Rekit into /root/Rekit, and runs server/deploy.sh (Docker, HTTPS
# with Caddy, nightly self-updates, a random password shown once). It also installs
# Claude Code on the server, plus two commands:
#   claude               Claude Code, for you (sign in the first time you run it)
#   rekit-claude-login   signs in Rekit's own "Claude Code" agent (Clean up / Make it build)
#
# Options: --domain NAME (required), --no-claude-code, --no-firewall, plus any
# deploy.sh option (--skip-dns-check, --no-auto-update...). Safe to run again.
set -euo pipefail

# Everything is in main(), so bash has read the whole script before running any
# of it: with `curl ... | bash`, a command reading stdin would otherwise eat the rest.
main() {
exec </dev/null
REPO_URL="https://github.com/Audios420/Rekit.git"
DIR="/root/Rekit"
DOMAIN="" CLAUDE=1 FIREWALL=1 PASS=()

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
warn() { printf '\n\033[1;33m!!  %s\033[0m\n' "$*" >&2; }
die()  { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --no-claude-code) CLAUDE=0; shift ;;
    --no-firewall) FIREWALL=0; shift ;;
    --skip-dns-check|--no-auto-update|--no-caddy) PASS+=("$1"); shift ;;
    -h|--help) sed -n '2,17p' "$0" 2>/dev/null || true; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done
[ -n "$DOMAIN" ] || die "add --domain, e.g. --domain rekit.example.com"
[ "$(id -u)" = 0 ] || die "run this as root (in Hostinger's browser terminal you already are)"
export DEBIAN_FRONTEND=noninteractive

say "Updating Ubuntu (a few minutes)"
apt-get update -qq
apt-get -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade >/dev/null || warn "some updates didn't install; carrying on"
apt-get install -y -qq git curl ca-certificates ufw openssl util-linux >/dev/null

if [ "$FIREWALL" = 1 ]; then
  say "Turning on the firewall (SSH, web)"
  ufw allow OpenSSH >/dev/null; ufw allow 22/tcp >/dev/null
  ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ufw allow 443/udp >/dev/null
  ufw --force enable >/dev/null && ufw status | head -12
fi

say "Getting Rekit"
if [ -d "$DIR/.git" ]; then
  git -C "$DIR" fetch -q --depth 1 origin main && git -C "$DIR" reset -q --hard FETCH_HEAD
else
  git clone -q --depth 1 "$REPO_URL" "$DIR"
fi
echo "Rekit $(git -C "$DIR" log -1 --format='%h, %cs: %s')"

# Wait for DNS, so Caddy can get the HTTPS certificate on the first try.
MYIP=$(curl -4 -fsS --max-time 10 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 10 https://ifconfig.me 2>/dev/null || true)
if [[ " ${PASS[*]-} " != *" --skip-dns-check "* ]]; then
  say "Waiting for $DOMAIN to point at this server (${MYIP:-?})"
  for i in $(seq 1 60); do
    DNSIP=$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1 {print $1}' || true)
    [ -n "$DNSIP" ] && [ "$DNSIP" = "$MYIP" ] && { echo "$DOMAIN -> $DNSIP. Good."; break; }
    if [ "$i" = 60 ]; then
      die "$DOMAIN still points at ${DNSIP:-nothing}, not ${MYIP:-this server}.
In Cloudflare: DNS > Records > the A record for '${DOMAIN%%.*}' must have content ${MYIP:-(the server IP)}
and Proxy status 'DNS only' (grey cloud, not orange). Then paste the same command again."
    fi
    if [ $((i % 6)) = 1 ]; then
      if [ -n "$DNSIP" ]; then
        echo "  $DOMAIN -> $DNSIP (not this server yet). In Cloudflare use 'DNS only' (grey cloud), content ${MYIP:-the server IP}. Checking every 10 s..."
      else
        echo "  $DOMAIN isn't found yet. Checking every 10 s (up to 10 minutes)..."
      fi
    fi
    sleep 10
  done
fi

say "Deploying Rekit (the first build takes 10 to 25 minutes; keep this page open)"
if ! bash "$DIR/server/deploy.sh" --domain "$DOMAIN" "${PASS[@]}" 2>&1 | tee /root/rekit-setup.log; then
  die "deploy.sh stopped (above; also in /root/rekit-setup.log). Fix that, then paste the same command again."
fi

cat > /usr/local/bin/rekit-claude-login <<WRAP
#!/bin/sh
exec "$DIR/server/claude-login.sh" "\$@"
WRAP
chmod 755 /usr/local/bin/rekit-claude-login

if [ "$CLAUDE" = 1 ]; then
  say "Installing Claude Code"
  if curl -fsSL https://claude.ai/install.sh | bash >/root/claude-install.log 2>&1 && [ -x /root/.local/bin/claude ]; then
    ln -sf /root/.local/bin/claude /usr/local/bin/claude
    grep -q '.local/bin' /root/.bashrc 2>/dev/null || echo 'export PATH="$HOME/.local/bin:$PATH"' >> /root/.bashrc
    echo "$(/usr/local/bin/claude --version 2>/dev/null || echo 'Claude Code installed')"
  else
    warn "Claude Code didn't install (see /root/claude-install.log). Rekit works without it."
  fi
fi

PW=$(sed -n 's/^REKIT_PASSWORD=//p' "$DIR/server/.env" | head -1)
say "All set"
cat <<DONE

  Rekit:     https://$DOMAIN
  Password:  $PW
             (save it in your password manager now; to see it again: rekit-password)

  Next, here in this terminal:
    1. claude                 sign in to Claude Code for yourself (open the link, paste the code back)
    2. rekit-claude-login     sign in Rekit's own Claude Code agent the same way
  Then in Rekit: Settings > AI > Agents > Add agent > Claude Code, move it to the top, press Test.

  Rekit updates itself every night. Log: /root/rekit-setup.log
DONE
cat > /usr/local/bin/rekit-password <<WRAP
#!/bin/sh
sed -n 's/^REKIT_PASSWORD=//p' "$DIR/server/.env" | head -1
WRAP
chmod 755 /usr/local/bin/rekit-password
}

main "$@"
