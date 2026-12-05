#!/bin/sh
# One-shot Grafana bootstrap: a read-only login for a reader who is not technical.
# Idempotent: creates the user if missing, otherwise resets the password to the one in deploy/.env,
# pins the Viewer role, and makes "Is Sentinel healthy?" her home page.
# Credentials reach curl only through private config files (-K): never argv, never the log.
set -eu
umask 077

api="${GRAFANA_API:-http://mon-grafana:3000}"
home_uid="is-sentinel-healthy"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

require_secret() {
  if ! printf '%s' "$2" | grep -Eq '^[A-Za-z0-9._~-]{24,128}$'; then
    echo "grafana-init: $1 must be 24-128 URL-safe characters (run deploy/init-env.sh)" >&2
    exit 64
  fi
}
require_secret GF_SECURITY_ADMIN_PASSWORD "${GF_SECURITY_ADMIN_PASSWORD:-}"
require_secret GRAFANA_VIEWER_PASSWORD "${GRAFANA_VIEWER_PASSWORD:-}"
login="${GRAFANA_VIEWER_LOGIN:-}"
if ! printf '%s' "$login" | grep -Eq '^[a-z][a-z0-9._-]{2,31}$'; then
  echo "grafana-init: GRAFANA_VIEWER_LOGIN must be 3-32 of a-z 0-9 . _ - and start with a letter" >&2
  exit 64
fi

printf 'user = "admin:%s"\n' "$GF_SECURITY_ADMIN_PASSWORD" > "$work/owner.rc"
printf 'user = "%s:%s"\n' "$login" "$GRAFANA_VIEWER_PASSWORD" > "$work/viewer.rc"

call() { # rc method path [body-file]
  if [ $# -eq 4 ]; then
    curl -fsS --max-time 15 -K "$work/$1" -X "$2" -H 'content-type: application/json' --data-binary "@$4" "$api$3"
  else
    curl -fsS --max-time 15 -K "$work/$1" -X "$2" "$api$3"
  fi
}

i=0
until curl -fsS --max-time 5 -o /dev/null "$api/api/health" 2>/dev/null; do
  i=$((i + 1)); [ "$i" -ge 60 ] && { echo "grafana-init: Grafana not ready after 120 s" >&2; exit 1; }
  sleep 2
done

first_id() { grep -o '"id":[0-9]*' | head -n 1 | cut -d: -f2; }

id=$(call owner.rc GET "/api/users/lookup?loginOrEmail=$login" 2>/dev/null | first_id || true)
if [ -z "$id" ]; then
  printf '{"name":"%s","login":"%s","password":"%s","OrgId":1}' "$login" "$login" "$GRAFANA_VIEWER_PASSWORD" > "$work/user.json"
  id=$(call owner.rc POST /api/admin/users "$work/user.json" | first_id)
  echo "grafana-init: created $login"
else
  printf '{"password":"%s"}' "$GRAFANA_VIEWER_PASSWORD" > "$work/password.json"
  call owner.rc PUT "/api/admin/users/$id/password" "$work/password.json" >/dev/null
  echo "grafana-init: $login exists; password synced from deploy/.env"
fi

printf '{"role":"Viewer"}' > "$work/role.json"
call owner.rc PATCH "/api/org/users/$id" "$work/role.json" >/dev/null

printf '{"homeDashboardUID":"%s","theme":"light","timezone":"browser"}' "$home_uid" > "$work/prefs.json"
call viewer.rc PUT /api/user/preferences "$work/prefs.json" >/dev/null
echo "grafana-init: $login is a Viewer; home page is \"Is Sentinel healthy?\""
