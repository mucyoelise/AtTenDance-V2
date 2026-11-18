# syntax=docker/dockerfile:1
# AtTenDance V2 production image. NOTE: written without access to Docker and not
# yet built; see README "Docker" for how to build and check it.

# ---- build stage: dlib compiles from source (several minutes, ~2 GB RAM) ----
FROM python:3.14-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake git \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

# ---- runtime stage ----
FROM python:3.14-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 libglib2.0-0 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --uid 10001 attendance
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index /wheels/* && rm -rf /wheels

WORKDIR /app
COPY wsgi.py VERSION ./
COPY app app
COPY deploy/gunicorn.conf.py deploy/gunicorn.conf.py

# Database, sessions and certificates live in the /data volume.
ENV DATA_DIR=/data \
    PYTHONUNBUFFERED=1 \
    CAMERA_SOURCE=browser \
    BIND=0.0.0.0:8000
RUN mkdir -p /data && chown attendance:attendance /data
VOLUME ["/data"]
USER attendance
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD python -c "import sys, urllib.request; sys.exit(urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status != 200)"

CMD ["gunicorn", "-c", "deploy/gunicorn.conf.py"]
