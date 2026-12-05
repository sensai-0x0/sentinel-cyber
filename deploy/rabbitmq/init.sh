#!/bin/sh
# One-shot broker bootstrap (ADR 0005). Idempotent: safe to run on every `up`.
#  1. Import definitions.json (vhost, exchanges, quorum queues, bindings; no users).
#  2. Create one broker user per service and grant exactly the permissions.tsv row for it.
# Credentials come from the environment and are written only to a private temp file for curl,
# never to argv (so `ps` never shows them) and never to the log.
set -eu
umask 077

api="${RABBITMQ_API:-http://rabbitmq:15672/api}"
vhost="sentinel"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

require_secret() {
  # Generated secrets are URL-safe; anything else would need JSON escaping, so refuse it.
  case "$2" in
    "" ) echo "rabbitmq-init: $1 is not set" >&2; exit 64 ;;
  esac
  if ! printf '%s' "$2" | grep -Eq '^[A-Za-z0-9._~-]{24,128}$'; then
    echo "rabbitmq-init: $1 must be 24-128 URL-safe characters" >&2
    exit 64
  fi
}

require_secret RABBITMQ_DEFAULT_PASS "${RABBITMQ_DEFAULT_PASS:-}"
printf 'user = "%s:%s"\n' "${RABBITMQ_DEFAULT_USER:?RABBITMQ_DEFAULT_USER is not set}" "$RABBITMQ_DEFAULT_PASS" > "$work/curlrc"

call() { # method path [body-file]
  if [ $# -eq 3 ]; then
    curl -fsS --max-time 15 -K "$work/curlrc" -X "$1" -H 'content-type: application/json' --data-binary "@$3" "$api$2" -o /dev/null
  else
    curl -fsS --max-time 15 -K "$work/curlrc" -X "$1" "$api$2" -o /dev/null
  fi
}

i=0
until call GET /overview 2>/dev/null; do
  i=$((i + 1)); [ "$i" -ge 60 ] && { echo "rabbitmq-init: management API not ready after 120 s" >&2; exit 1; }
  sleep 2
done

call POST /definitions /etc/sentinel/rabbitmq/definitions.json
echo "rabbitmq-init: definitions imported"

grep -v '^#' /etc/sentinel/rabbitmq/permissions.tsv | while IFS="$(printf '\t')" read -r user configure write read; do
  [ -z "$user" ] && continue
  # The name builds a variable name below; accept only the renderer's safe alphabet.
  if ! printf '%s' "$user" | grep -Eq '^[a-z][a-z0-9-]{0,31}$'; then
    echo "rabbitmq-init: unsafe user name in permissions.tsv" >&2; exit 65
  fi
  # Compose maps the host-side SENTINEL_AMQP_PASSWORD_<USER> to BROKER_PASSWORD_<USER> here, so
  # this container never sees an unregistered SENTINEL_* name (ADR 0015 §10).
  var="BROKER_PASSWORD_$(printf '%s' "$user" | tr 'a-z-' 'A-Z_')"
  eval "secret=\${$var:-}"
  require_secret "$var" "$secret"
  printf '{"password":"%s","tags":""}' "$secret" > "$work/user.json"
  call PUT "/users/$user" "$work/user.json"
  # JSON-escape the backslashes in the regexes.
  esc() { printf '%s' "$1" | sed 's/\\/\\\\/g'; }
  printf '{"configure":"%s","write":"%s","read":"%s"}' "$(esc "$configure")" "$(esc "$write")" "$(esc "$read")" > "$work/perm.json"
  call PUT "/permissions/$vhost/$user" "$work/perm.json"
  echo "rabbitmq-init: user $user ready"
done
echo "rabbitmq-init: done"
