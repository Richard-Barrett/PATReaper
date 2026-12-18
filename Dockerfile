# Override with an approved immutable digest for a production build.
ARG PYTHON_IMAGE=python:3.13-slim-trixie
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY requirements-runtime.txt requirements-postgres.txt pyproject.toml README.md ./
COPY src ./src
RUN python -m pip wheel --wheel-dir /wheels -r requirements-postgres.txt .

FROM ${PYTHON_IMAGE}
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY --from=build /wheels /wheels
RUN python -m pip install --no-cache-dir --upgrade 'pip' 'setuptools>=78.1.1,<83' \
    && python -m pip install --no-cache-dir --no-index --find-links=/wheels 'patreaper[postgres]' \
    && python -m pip check \
    && python -m pip uninstall -y setuptools pip \
    && python -c "import pathlib, shutil, sysconfig; shutil.rmtree(pathlib.Path(sysconfig.get_path('stdlib')) / 'ensurepip', ignore_errors=True)" \
    && rm -rf /wheels \
    && groupadd --gid 10001 patreaper \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin patreaper
COPY scripts/smoke.py /opt/patreaper-smoke.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["patreaper"]
CMD ["--help"]
