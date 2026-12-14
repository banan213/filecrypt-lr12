# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG APP_VERSION=1.2.1
ARG APP_COMMIT=unknown
ARG APP_BUILD_TIME=unknown

WORKDIR /src

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.buildVersion=${APP_VERSION} -X main.buildCommit=${APP_COMMIT} -X main.buildTime=${APP_BUILD_TIME}" \
    -o /out/filecrypt ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot

ARG APP_VERSION=1.2.1
ARG APP_COMMIT=unknown
ARG APP_BUILD_TIME=unknown

LABEL org.opencontainers.image.title="filecrypt-lr12" \
      org.opencontainers.image.description="Coursework Variant 2: Asymmetric file encryption web application (RSA-OAEP-SHA256 + AES-256-GCM)" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${APP_COMMIT}" \
      org.opencontainers.image.created="${APP_BUILD_TIME}"

WORKDIR /app

COPY --from=builder --chown=nonroot:nonroot /out/filecrypt /app/filecrypt
COPY --chown=nonroot:nonroot config.json /app/config.json

ENV BIND_HOST=0.0.0.0 \
    PORT=8080

EXPOSE 8080

USER nonroot:nonroot

ENTRYPOINT ["/app/filecrypt", "-config", "/app/config.json"]
