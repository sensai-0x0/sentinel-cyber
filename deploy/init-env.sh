#!/usr/bin/env bash
# Write deploy/.env from deploy/.env.example, filling every empty value with a fresh random secret.
# Idempotent: an existing deploy/.env is kept, and only keys it lacks are appended. Prints key
# names only, never values.
set -euo pipefail
cd "$(dirname "$0")"
umask 077

example=.env.example
target=.env
[[ -f "$target" ]] || : > "$target"
chmod 0600 "$target"

secret() { python3 -I -c 'import secrets; print(secrets.token_urlsafe(32))'; }
uuid4()  { python3 -I -c 'import uuid; print(uuid.uuid4())'; }
# The simulator requires a 64-bit seed in [2**32, 2**64).
seed()   { python3 -I -c 'import secrets; print(secrets.randbelow(2**64 - 2**32) + 2**32)'; }

added=()
while IFS= read -r line; do
  [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]] || continue
  key="${BASH_REMATCH[1]}"; value="${BASH_REMATCH[2]}"
  grep -q "^${key}=" "$target" && continue
  if [[ -z "$value" ]]; then
    case "$key" in
      OPENCTI_ADMIN_TOKEN) value=$(uuid4) ;;
      SENTINEL_SIM_SEED) value=$(seed) ;;
      SENTINEL_LLM_EGRESS_ALLOWLIST) value="" ;;
      *) value=$(secret) ;;
    esac
  fi
  printf '%s=%s\n' "$key" "$value" >> "$target"
  added+=("$key")
done < "$example"

if ((${#added[@]})); then
  echo "deploy/.env: added ${added[*]}"
else
  echo "deploy/.env: up to date"
fi
