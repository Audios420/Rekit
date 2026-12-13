#!/usr/bin/env bash
# Sign Rekit's "Claude Code" agent in to your Claude account. Run it once on the
# server (as root); it opens Claude Code's sign-in inside the Rekit container:
# open the link it prints, sign in, and paste the code back here.
#
#   sudo server/claude-login.sh            sign in
#   sudo server/claude-login.sh status     show who it's signed in as
#   sudo server/claude-login.sh logout     sign out
#
# The sign-in is kept in Rekit's data volume (/data/secrets/claude-code), so it
# survives updates. Then add the agent in the site: Settings > AI > Agents >
# Add agent > Claude Code, and move it to the top.
set -euo pipefail
SRV="$(cd "$(dirname "$0")" && pwd)"
cd "$SRV"
COMPOSE=(docker compose)
if [ -f .env ] && grep -q '^REKIT_NO_CADDY=1' .env; then
  COMPOSE+=(-f docker-compose.yml -f docker-compose.local.yml)
  [ -f docker-compose.override.yml ] && COMPOSE+=(-f docker-compose.override.yml)
fi
"${COMPOSE[@]}" exec -T rekit sh -c 'command -v claude >/dev/null' \
  || { echo "Claude Code isn't in the Rekit container yet. Update Rekit first: sudo $SRV/update.sh --apply --force" >&2; exit 1; }
case "${1:-login}" in
  status) exec "${COMPOSE[@]}" exec -T rekit claude auth status ;;
  logout) exec "${COMPOSE[@]}" exec -it rekit claude auth logout ;;
  login)
    "${COMPOSE[@]}" exec -it rekit claude auth login
    echo
    "${COMPOSE[@]}" exec -T rekit claude auth status || true
    echo
    echo "Now in Rekit: Settings > AI > Agents > Add agent > Claude Code, move it to the top, and press Test."
    ;;
  *) echo "usage: $0 [login|status|logout]" >&2; exit 2 ;;
esac
