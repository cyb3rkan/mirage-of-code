# mirage-of-code: the honeypot as an unprivileged container (docs/deploy.md).
# Base images are pinned by digest; update tag and digest together.

# --- liboqs: sntrup761 for the persona's KEX list (same commit as .github/workflows/ci.yml)
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS liboqs
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git cmake ninja-build gcc libc6-dev
ENV LIBOQS_COMMIT=53cad902c0e2b9104de2497c0cf2c86d1f6a2b83
RUN git init -q /src && cd /src \
    && git fetch -q --depth 1 https://github.com/open-quantum-safe/liboqs "$LIBOQS_COMMIT" \
    && git checkout -q FETCH_HEAD \
    && cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DOQS_DIST_BUILD=ON \
        -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
        -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024;KEM_ntruprime_sntrup761" \
        -DCMAKE_INSTALL_PREFIX=/opt/liboqs -DCMAKE_INSTALL_LIBDIR=lib \
    && cmake --build build && cmake --install build

# --- the application and its locked dependencies
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS app
COPY --from=ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f /uv /usr/local/bin/uv
ENV UV_PYTHON=/usr/local/bin/python3.12 UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project --compile-bytecode
COPY src ./src
RUN uv sync --locked --no-dev --no-editable --compile-bytecode

# --- the image that runs
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# umac-* (libnettle) and sntrup761 (liboqs) are loaded with ctypes: ldconfig must know them
RUN apt-get update \
    && apt-get install -y --no-install-recommends libnettle8t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=liboqs /opt/liboqs/lib/ /usr/local/lib/
RUN ldconfig && ldconfig -p | grep -q 'liboqs\.so' \
    && groupadd --gid 10001 mirage \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin mirage \
    && install -d -o 10001 -g 10001 -m 0700 /data
COPY --from=app /app/.venv /app/.venv
COPY data/personas /app/data/personas
COPY data/providers /app/data/providers
ENV PATH=/app/.venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
USER 10001:10001
VOLUME /data
EXPOSE 2222
# Ctrl+C's way out (KeyboardInterrupt): sessions closed, log flushed
STOPSIGNAL SIGINT
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["mirage", "health", "--config", "/etc/mirage/config.yaml"]
ENTRYPOINT ["mirage"]
CMD ["serve", "--config", "/etc/mirage/config.yaml"]
