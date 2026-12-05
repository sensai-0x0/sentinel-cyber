# Allow-listing forward proxy: the analysis network's only route off the host (ADR 0005, ADR 0007).
FROM alpine:3.24.4
RUN apk add --no-cache squid=7.6-r0 \
 && install -d -o squid -g squid -m 0750 /var/run/squid /var/cache/squid /etc/squid/runtime
COPY --chmod=0444 squid.conf /etc/squid/squid.conf
COPY --chmod=0555 entrypoint.sh /usr/local/bin/entrypoint.sh
USER squid
EXPOSE 3128
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD squid -k check || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
