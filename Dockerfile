FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DOMAINGUARD_DB=/data/domainguard.sqlite3
RUN useradd --create-home --uid 10001 dg && mkdir -p /data && chown dg /data
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY pyproject.toml README.md LICENSE ./
COPY domainguard ./domainguard
RUN pip install --no-cache-dir --no-deps --no-build-isolation .
USER dg
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4)" || exit 1
CMD ["domainguard", "serve", "--host", "0.0.0.0", "--port", "8000"]
