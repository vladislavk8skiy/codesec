# Pinned toolchain and runtime; model training is a separate service job.
ARG REGISTRY=mirror.gcr.io
FROM ${REGISTRY}/library/golang:1.27@sha256:2920bb124f1a2e12a1d39f0cab756ae0068441ee1da7655dec7f5e374944095b AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -mod=readonly -trimpath -o /out/platform ./cmd/platform

FROM ${REGISTRY}/library/ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852 AS service
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates=20260816ubuntu0.24.04.2 git=1:2.43.0-1ubuntu7.4 curl=8.5.0-2ubuntu10.16 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /out/platform /app/platform
ARG SOURCE_REVISION=unknown
LABEL org.opencontainers.image.revision=$SOURCE_REVISION
ENV HTTP_ADDR=:8080 WORKSPACE_DIR=/tmp/codesec-workspace
EXPOSE 8080
ENTRYPOINT ["/app/platform"]

FROM service AS analyzer
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang=1:18.0-59~exp2 clang-18=1:18.1.3-1ubuntu1 gitleaks=8.16.0-1ubuntu0.24.04.3 \
    python3=3.12.3-0ubuntu2.1 python3-pip=24.0+dfsg-1ubuntu1.3 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-analyzers.txt /app/requirements-analyzers.txt
RUN pip3 install --break-system-packages --no-cache-dir -r /app/requirements-analyzers.txt
COPY rules ./rules
