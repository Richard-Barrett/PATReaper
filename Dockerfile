# Override with an approved immutable digest for a production build.
ARG PYTHON_IMAGE=python:3.13-slim-bookworm
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
WORKDIR /build
COPY requirements-runtime.txt requirements-postgres.txt pyproject.toml README.md ./
COPY src ./src
RUN python -m pip wheel --wheel-dir /wheels -r requirements-postgres.txt .

FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY --from=build /wheels /wheels
RUN python -m pip install --no-cache-dir --no-index --find-links=/wheels 'cpatreaper[postgres]' \
    && rm -rf /wheels \
    && groupadd --gid 10001 cpatreaper \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin cpatreaper
COPY scripts/smoke.py /opt/cpatreaper-smoke.py
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["cpatreaper"]
CMD ["--help"]
