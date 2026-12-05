# sentinel-emitter: the simulated organisation (ADR 0005, net: emit). Built by deploy/docker-compose.yml.
# Two stages: uv resolves the locked environment, the runtime image carries only the venv and code.
FROM python:3.13.18-slim AS build
# uv pinned to the version that wrote uv.lock; installed from PyPI with its hash checked by pip.
RUN pip install --no-cache-dir --disable-pip-version-check uv==0.9.4
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY emitter ./emitter
COPY config ./config
RUN uv sync --locked --no-dev --no-editable

FROM python:3.13.18-slim
RUN groupadd --system --gid 10001 sentinel \
 && useradd --system --uid 10001 --gid sentinel --no-create-home --shell /usr/sbin/nologin sentinel
WORKDIR /app
COPY --from=build --chown=root:root /app/.venv /app/.venv
COPY --from=build --chown=root:root /app/config /app/config
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER sentinel
# The seed (SENTINEL_SIM_SEED) and the broker URL (SENTINEL_EMITTER_AMQP_URL) come from the
# environment only. Never bake them into the image.
ENTRYPOINT ["sentinel-emitter", "--config-dir", "/app/config"]
CMD ["--broker"]
