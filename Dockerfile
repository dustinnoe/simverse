# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/simversed ./cmd/simversed

FROM alpine:3.21
RUN apk add --no-cache iproute2 ca-certificates tzdata \
    && mkdir -p /var/lib/simverse /etc/simverse/scenarios

COPY --from=builder /out/simversed /usr/local/bin/simversed
COPY scenarios/ /etc/simverse/scenarios/

ENV SIMVERSE_TLD=simverse \
    SIMVERSE_DEVICE_CIDR=10.10.0.0/16 \
    SIMVERSE_DSN=sqlite:///var/lib/simverse/state.db \
    SIMVERSE_DATA_DIR=/var/lib/simverse \
    SIMVERSE_SCENARIO=/etc/simverse/scenarios/default.yaml

EXPOSE 8080/tcp 8443/tcp 9090/tcp 53/udp 53/tcp 51820/udp 22/tcp 161/udp

VOLUME ["/var/lib/simverse"]

ENTRYPOINT ["/usr/local/bin/simversed"]
