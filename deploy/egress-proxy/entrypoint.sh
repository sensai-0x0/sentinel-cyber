#!/bin/sh
# Render the allowlist from SENTINEL_LLM_EGRESS_ALLOWLIST (comma-separated host names), then run
# squid in the foreground. An empty or unset allowlist denies everything: fail closed. An entry that
# is not a plain DNS host name stops the proxy from starting.
set -eu
list=/etc/squid/runtime/allowlist.txt
: > "$list"
hostname_re='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'

# Split on commas without a pipeline, so `exit` below leaves this shell, not a subshell.
old_ifs=$IFS
IFS=','
set -f
for host in ${SENTINEL_LLM_EGRESS_ALLOWLIST:-}; do
  host=$(printf '%s' "$host" | tr -d '[:space:]')
  [ -z "$host" ] && continue
  # Exact host names only: no wildcards, IP addresses, ports or schemes.
  if ! printf '%s' "$host" | grep -Eq "$hostname_re" || printf '%s' "$host" | grep -Eq '^[0-9.]+$'; then
    echo "egress-proxy: refusing allowlist entry that is not a plain DNS host name" >&2
    exit 64
  fi
  printf '%s\n' "$host" >> "$list"
done
set +f
IFS=$old_ifs

echo "egress-proxy: $(grep -c . "$list" || true) allow-listed host(s)" >&2
exec squid -N -d1 -f /etc/squid/squid.conf
