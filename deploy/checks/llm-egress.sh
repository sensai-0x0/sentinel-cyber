#!/bin/sh
# Prove that LLM calls from the analysis network can leave only through the allow-listing proxy
# (ADR 0005, ADR 0007, rules/ai-security.md "Capabilities"). Runs where the agent network runs:
# on `analysis` only. Like the model gateway, it passes the registered SENTINEL_LLM_PROXY_URL
# explicitly; no ambient proxy variable is set (ADR 0015 §5). Exit 0 only if every check holds.
#
#  1. Direct egress (proxy bypassed) to an internet host fails: the network is internal.
#  2. Through the proxy, a host that is not allow-listed is refused (403).
#  3. Through the proxy, plain HTTP is refused: TLS tunnels only.
#  4. Through the proxy, an IP literal is refused (no allowlist bypass by address).
#  5. Through the proxy, internal services are refused (no SSRF into the broker or OpenSearch).
#  6. The broker is reachable directly: the bus is the one internal path the agents need.
#  7. For each allow-listed host, a TLS session through the proxy completes.
set -u
fail=0
proxy="${SENTINEL_LLM_PROXY_URL:?SENTINEL_LLM_PROXY_URL is not set}"
case "$proxy" in
  http://egress-proxy:*) ;;
  *) echo "FAIL  SENTINEL_LLM_PROXY_URL must name the registered egress-proxy host"; exit 1 ;;
esac
pass() { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fail=1; }

# 1: proxy bypassed. An internal network has no route out, so this must not connect.
if curl -sS --noproxy '*' --max-time 6 -o /dev/null https://example.com 2>/dev/null; then
  bad "direct egress reached the internet; the analysis network is not internal"
else
  pass "direct egress blocked (no route without the proxy)"
fi

# Status a request through the proxy gets. CONNECT refusals surface as curl exit 56 with the
# proxy's status in the error; -w http_connect gives it directly.
via_proxy() { curl -s --max-time 10 --proxy "$SENTINEL_LLM_PROXY_URL" -o /dev/null -w '%{http_connect} %{http_code}' "$@" 2>/dev/null; }

# 2: non-allow-listed host.
r=$(via_proxy https://example.com)
case "$r" in 403*) pass "non-allow-listed host refused by proxy ($r)";; *) bad "non-allow-listed host not refused: $r";; esac

# 3: plain HTTP through the proxy.
r=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' --proxy "$SENTINEL_LLM_PROXY_URL" http://example.com 2>/dev/null)
case "$r" in 403) pass "plain HTTP refused by proxy";; *) bad "plain HTTP not refused: $r";; esac

# 4: IP literal (RFC 5737 documentation address).
r=$(via_proxy https://192.0.2.10)
case "$r" in 403*) pass "IP literal refused by proxy";; *) bad "IP literal not refused: $r";; esac

# 5: internal services through the proxy.
for target in https://rabbitmq:15672 https://opensearch:9200 https://egress-proxy:3128; do
  r=$(via_proxy "$target")
  case "$r" in 403*) pass "internal target refused by proxy ($target)";; *) bad "proxy let a request reach $target: $r";; esac
done

# 6: the broker, directly. Send the AMQP 0-9-1 protocol header; a broker answers Connection.Start.
n=$(printf 'AMQP\000\000\011\001' | curl -s --noproxy '*' --max-time 3 telnet://rabbitmq:5672 2>/dev/null | wc -c)
if [ "$n" -gt 0 ]; then
  pass "broker reachable directly on rabbitmq:5672 (AMQP handshake answered)"
else
  bad "broker not reachable from the analysis network"
fi

# 7: allow-listed hosts.
hosts=$(printf '%s' "${SENTINEL_LLM_EGRESS_ALLOWLIST:-}" | tr ',' ' ')
if [ -z "$(printf '%s' "$hosts" | tr -d ' ')" ]; then
  echo "SKIP  no allow-listed host configured: the proxy denies everything (fail closed)"
else
  for host in $hosts; do
    # Any HTTP status means the TLS tunnel was established and verified end to end.
    r=$(via_proxy "https://$host/")
    case "$r" in
      "200 "[1-5]??) pass "allow-listed host reachable over TLS through the proxy ($host: HTTP ${r#* })";;
      *) bad "allow-listed host $host not reachable through the proxy: $r";;
    esac
  done
fi

[ "$fail" -eq 0 ] && echo "llm-egress: all checks passed" || echo "llm-egress: FAILED"
exit "$fail"
