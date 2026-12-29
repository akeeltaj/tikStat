# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /out/tikstat ./cmd/tikstat

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="tikstat" \
      org.opencontainers.image.description="Clean-room Prometheus Pull exporter for MikroTik RouterOS v7 HTTPS REST API" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/tikstat /tikstat

EXPOSE 9436

USER nonroot:nonroot
ENTRYPOINT ["/tikstat"]
