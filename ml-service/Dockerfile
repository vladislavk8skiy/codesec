# Training and inference share code/dependencies, but training is an explicit job.
ARG REGISTRY=docker.io
FROM ${REGISTRY}/library/python:3.11-slim@sha256:673719e071ecf27434fd2635bbd8d00f49f4fdd81f243143438a42ced8bedf60 AS base
WORKDIR /app

COPY requirements.lock .
RUN pip install --no-cache-dir --no-deps -r requirements.lock && pip check
ARG SOURCE_REVISION=unknown
ENV SOURCE_REVISION=${SOURCE_REVISION}
COPY . .

FROM base AS test
RUN pip install --no-cache-dir --no-deps -r requirements-dev.lock && pip check
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HTTP_ADDR=:8080
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --retries=5 CMD python -c "import json,urllib.request; r=json.load(urllib.request.urlopen('http://localhost:8080/healthz',timeout=3)); assert r['status']=='ok'"
CMD ["python", "async_worker.py"]
