FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --upgrade pip build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    CLONERADAR_WATCHLIST=/app/watchlist.yaml \
    CLONERADAR_DB=sqlite:////data/clone-radar.db \
    HOST=0.0.0.0 PORT=8000
RUN useradd --create-home --uid 10001 radar && mkdir -p /data /app && chown radar /data
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
COPY watchlist.yaml /app/watchlist.yaml
COPY examples /app/examples
USER radar
WORKDIR /app
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,os;urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/healthz',timeout=4)"
# watch + dashboard in one process; override with `cloneradar watch` / `cloneradar serve` to split them
CMD ["cloneradar", "run"]
