# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ cmd/
COPY internal/ internal/
COPY runners.go webui.go ./
COPY --from=web /src/web/dist/ web/dist/
# Both runners are embedded in every gateway, regardless of its own architecture.
RUN --mount=type=cache,target=/root/.cache/go-build \
    mkdir -p runners && \
    for arch in amd64 arm64; do \
      GOOS=linux GOARCH=$arch go build -mod=readonly -trimpath -ldflags="-s -w" \
        -o runners/gw-runner-linux-$arch ./cmd/gw-runner || exit 1; \
    done && \
    go test -mod=readonly -count=1 ./...
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/ai-gateway ./cmd/gateway

# Only architecture-independent data is copied from this native stage.
FROM --platform=$BUILDPLATFORM alpine:3.23 AS certs
RUN apk add --no-cache ca-certificates tzdata

FROM alpine:3.23
WORKDIR /app
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=certs /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /out/ai-gateway /app/ai-gateway
ENV PORT=8080 \
    DB_DRIVER=sqlite \
    DB_DSN=/app/data/gateway.db \
    GATEWAY_MASTER_KEY_FILE=/app/secrets/master.key
VOLUME ["/app/data", "/app/secrets"]
EXPOSE 8080
CMD ["/app/ai-gateway"]
