#!/usr/bin/env bash
# Rekit's updater. Runs on the server itself (as root, from systemd), never
# inside the website's container, so the website can't control Docker.
#
#   update.sh --check       fetch GitHub's main branch and record whether it's newer
#   update.sh --apply       update now if main is newer (--force: rebuild even if not)
#   update.sh --nightly     what the nightly timer runs: check, and apply when
#                           REKIT_AUTO_UPDATE=1 in .env (the default)
#   update.sh --requested   what the "Check now" / "Update now" buttons start: reads
#                           updates/inbox/request, which the website writes ("check" or "update")
#
# An update: fetch main, build the new image while the old one keeps running,
# switch over, wait for the health check, and go back to the previous version
# if the build or the health check fails. Password (.env) and data (the Docker
# volume) are untouched. Progress goes to updates/status.json, which the
# website shows in Settings.
set -uo pipefail

SRV="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$SRV")"
UPD="$SRV/updates"
UPSTREAM="${REKIT_UPSTREAM:-https://github.com/Audios420/Rekit.git}"
BRANCH="${REKIT_BRANCH:-main}"
LOG="$UPD/update.log"
MODE="${1:---check}"
FORCE=0
[ "${2:-}" = "--force" ] && FORCE=1

env_get() { [ -f "$SRV/.env" ] && sed -n "s/^$1=//p" "$SRV/.env" | head -1; }
AUTO="$(env_get REKIT_AUTO_UPDATE)"; AUTO="${AUTO:-1}"
COMPOSE=(docker compose --project-directory "$SRV")
SERVICES=()
if [ "$(env_get REKIT_NO_CADDY)" = 1 ]; then
  COMPOSE+=(-f "$SRV/docker-compose.yml" -f "$SRV/docker-compose.local.yml")
  # Named files turn off compose's automatic override file, so add it back.
  [ -f "$SRV/docker-compose.override.yml" ] && COMPOSE+=(-f "$SRV/docker-compose.override.yml")
  SERVICES=(rekit)
fi

INBOX="$UPD/inbox"
# updates/ is root's (the website reads it, read-only). The website (uid 10001
# in its container) can write only in updates/inbox, and this script only ever
# reads a few letters from there.
mkdir -p "$UPD" "$INBOX"
chown root:root "$UPD" 2>/dev/null || true
chmod 755 "$UPD"
chown 10001:10001 "$INBOX" 2>/dev/null || true
chmod 700 "$INBOX"

clean() { printf '%s' "$1" | tr -d '"\\' | tr '\n\r\t' '   ' | cut -c1-300; }
STATE="idle" MESSAGE="" LATEST="" LATEST_SUBJECT="" LATEST_DATE=""
status() {
  STATE="$1"; MESSAGE="${2:-}"
  local cur cur_date cur_subject
  cur=$(git -C "$REPO" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
  cur_date=$(git -C "$REPO" log -1 --format=%cI HEAD 2>/dev/null || true)
  cur_subject=$(git -C "$REPO" log -1 --format=%s HEAD 2>/dev/null || true)
  local tmp="$UPD/.status.json.$$"
  cat > "$tmp" <<EOF
{
  "state": "$(clean "$STATE")",
  "message": "$(clean "$MESSAGE")",
  "current": "$(clean "$cur")",
  "current_date": "$(clean "$cur_date")",
  "current_subject": "$(clean "$cur_subject")",
  "latest": "$(clean "$LATEST")",
  "latest_date": "$(clean "$LATEST_DATE")",
  "latest_subject": "$(clean "$LATEST_SUBJECT")",
  "checked_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "auto": $([ "$AUTO" = 1 ] && echo true || echo false),
  "branch": "$(clean "$BRANCH")"
}
EOF
  chmod 644 "$tmp" && mv -f "$tmp" "$UPD/status.json"
  echo "[$(date -u +%FT%TZ)] $STATE: $MESSAGE" >> "$LOG"
}

# Keep the log short.
[ -f "$LOG" ] && [ "$(wc -l < "$LOG")" -gt 2000 ] && tail -n 1000 "$LOG" > "$LOG.tmp" && mv -f "$LOG.tmp" "$LOG"

ensure_repo() {
  if [ ! -d "$REPO/.git" ]; then
    git -C "$REPO" init -q && git -C "$REPO" remote add origin "$UPSTREAM" || return 1
  fi
  git -C "$REPO" remote set-url origin "$UPSTREAM"
}

fetch() {
  status checking "Asking GitHub for the newest version"
  if ! ensure_repo || ! git -C "$REPO" fetch -q --depth 1 origin "$BRANCH" >>"$LOG" 2>&1; then
    status failed "Couldn't reach GitHub to check for updates"
    return 1
  fi
  LATEST=$(git -C "$REPO" rev-parse --short=12 FETCH_HEAD)
  LATEST_DATE=$(git -C "$REPO" log -1 --format=%cI FETCH_HEAD)
  LATEST_SUBJECT=$(git -C "$REPO" log -1 --format=%s FETCH_HEAD)
  return 0
}

is_newer() {
  local head fetched
  head=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo none)
  fetched=$(git -C "$REPO" rev-parse FETCH_HEAD)
  [ "$head" != "$fetched" ]
}

healthy() {
  for _ in $(seq 1 40); do
    if "${COMPOSE[@]}" exec -T rekit bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /healthz HTTP/1.0\r\n\r\n" >&3 && head -1 <&3' 2>/dev/null | grep -q 200; then
      return 0
    fi
    sleep 3
  done
  return 1
}

apply() {
  local prev target
  prev=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || true)
  target=$(git -C "$REPO" rev-parse FETCH_HEAD)
  status updating "Getting version ${target:0:12}"
  # .env and updates/ are not tracked by git, so this leaves the password and status alone.
  git -C "$REPO" reset -q --hard "$target" >>"$LOG" 2>&1 || { status failed "Couldn't switch to the new version"; return 1; }
  status updating "Building the new version (this takes several minutes; the site keeps working)"
  if ! "${COMPOSE[@]}" build >>"$LOG" 2>&1; then
    [ -n "$prev" ] && git -C "$REPO" reset -q --hard "$prev" >>"$LOG" 2>&1
    status failed "The new version didn't build, so Rekit stays on the version it had. Details: $UPD/update.log"
    return 1
  fi
  status updating "Restarting Rekit on the new version"
  "${COMPOSE[@]}" up -d "${SERVICES[@]}" >>"$LOG" 2>&1
  if healthy; then
    docker image prune -f >/dev/null 2>&1 || true
    status up-to-date "Updated to the newest version"
    return 0
  fi
  status failed "The new version didn't start; going back to the previous one"
  if [ -n "$prev" ]; then
    git -C "$REPO" reset -q --hard "$prev" >>"$LOG" 2>&1
    "${COMPOSE[@]}" build >>"$LOG" 2>&1 && "${COMPOSE[@]}" up -d "${SERVICES[@]}" >>"$LOG" 2>&1
    healthy && status failed "The new version didn't start, so Rekit went back to the previous version. Details: $UPD/update.log" \
            || status failed "Rekit isn't starting. Look at: docker compose logs rekit"
  fi
  return 1
}

check_only() {
  fetch || return 1
  if is_newer; then status available "A newer version is available"; else status up-to-date "Rekit is up to date"; fi
}

update_now() {
  fetch || return 1
  if is_newer || [ "$FORCE" = 1 ]; then apply; else status up-to-date "Rekit is up to date"; fi
}

# Everything runs from main(), which bash reads whole before starting: an
# update replaces this file on disk while it runs.
main() {
  local req=""
  if [ "$MODE" = --requested ]; then
    # Take the request first, so a busy updater doesn't leave it to fire again.
    [ -f "$INBOX/request" ] && [ ! -L "$INBOX/request" ] && req=$(head -c 16 "$INBOX/request" | tr -dc 'a-z')
    rm -f "$INBOX/request"
  fi
  # One update at a time.
  exec 9>"$UPD/.lock"
  if ! flock -n 9; then echo "another update is running"; return 0; fi
  case "$MODE" in
    --check) check_only ;;
    --apply) update_now ;;
    --nightly) if [ "$AUTO" = 1 ]; then update_now; else check_only; fi ;;
    --requested)
      case "$req" in
        update) update_now ;;
        check) check_only ;;
        *) echo "no valid request" ;;
      esac ;;
    -h|--help) sed -n '2,17p' "$0" ;;
    *) echo "unknown option $MODE (see --help)"; return 2 ;;
  esac
}

main; exit $?
