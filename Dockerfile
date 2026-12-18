# Use the same approved Python image (preferably an immutable digest) for all stages.
ARG PYTHON_IMAGE=python:3.13-alpine
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY requirements-runtime.txt requirements-postgres.txt pyproject.toml README.md ./
COPY src ./src
# Fail rather than silently compiling third-party dependencies on an unsupported ABI.
RUN python -m pip wheel --only-binary=:all: --wheel-dir /wheels -r requirements-postgres.txt \
    && python -m pip wheel --no-deps --wheel-dir /wheels .

FROM ${PYTHON_IMAGE}
RUN if command -v apk >/dev/null; then apk upgrade --no-cache; \
    elif command -v apt-get >/dev/null; then apt-get update \
      && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*; \
    else exit 1; fi
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels,ro \
    python -m pip install --no-cache-dir --no-index --find-links=/wheels 'patreaper[postgres]' \
    && python -m pip check \
    && python -m pip uninstall -y setuptools pip \
    && python -c "import pathlib, shutil, sysconfig; shutil.rmtree(pathlib.Path(sysconfig.get_path('stdlib')) / 'ensurepip', ignore_errors=True)" \
    && if command -v apk >/dev/null; then addgroup -g 10001 patreaper \
      && adduser -D -H -u 10001 -G patreaper -s /sbin/nologin patreaper; \
    else groupadd --gid 10001 patreaper \
      && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin patreaper; fi
COPY scripts/smoke.py /opt/patreaper-smoke.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["patreaper"]
CMD ["--help"]
