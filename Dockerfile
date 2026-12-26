# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/dustinnoe/simverse/internal/version.Version=${VERSION} -X github.com/dustinnoe/simverse/internal/version.Commit=${COMMIT} -X github.com/dustinnoe/simverse/internal/version.Date=${BUILD_DATE}" \
    -o /out/simversed ./cmd/simversed

FROM alpine:3.21
RUN apk add --no-cache iproute2 ca-certificates tzdata \
    && mkdir -p /var/lib/simverse /etc/simverse/scenarios/examples /etc/simverse/scenarios/local

COPY --from=builder /out/simversed /usr/local/bin/simversed
COPY examples/scenarios/ /etc/simverse/scenarios/examples/

ENV SIMVERSE_TLD=simverse \
    SIMVERSE_DEVICE_CIDR=10.10.0.0/16 \
    SIMVERSE_DSN=sqlite:///var/lib/simverse/state.db \
    SIMVERSE_DATA_DIR=/var/lib/simverse \
    SIMVERSE_SCENARIO=/etc/simverse/scenarios/examples/default.yaml

EXPOSE 8080/tcp 8443/tcp 9090/tcp 53/udp 53/tcp 51820/udp 22/tcp 135/tcp 161/udp 445/tcp 5985/tcp 5986/tcp 49152/tcp

VOLUME ["/var/lib/simverse"]

ENTRYPOINT ["/usr/local/bin/simversed"]
