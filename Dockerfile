# Stage 1: Build React console
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install
COPY web/ ./
RUN npm run build

# Stage 2: Cross-compile Landlock runners + Build Go single binary
FROM golang:1.24-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/web/dist ./web/dist
RUN mkdir -p runners \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o runners/gw-runner-linux-amd64 ./cmd/gw-runner \
    && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o runners/gw-runner-linux-arm64 ./cmd/gw-runner \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ai-gateway ./cmd/gateway

# Stage 3: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=go-builder /out/ai-gateway /app/ai-gateway
VOLUME ["/app/data"]
EXPOSE 8080
ENV PORT=8080 \
    DB_DRIVER=sqlite \
    DB_DSN=/app/data/gateway.db \
    GATEWAY_MASTER_KEY_FILE=/app/data/master.key
CMD ["/app/ai-gateway"]
