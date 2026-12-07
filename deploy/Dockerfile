# Multi-stage production team sidecar image for ctxguard (Go proxy + TS CLI + Semantic Index)
FROM golang:1.22-alpine AS go-builder
WORKDIR /src/go-proxy
COPY go-proxy/go.mod ./
COPY go-proxy/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ctxguard-proxy ./cmd/ctxguard-proxy

FROM node:22-alpine AS ts-builder
WORKDIR /src
COPY package.json package-lock.json tsconfig.json biome.json ./
COPY src/ ./src/
RUN npm ci && npm run build && npm prune --omit=dev

FROM node:22-alpine AS runtime
WORKDIR /app
RUN addgroup -S ctxguard && adduser -S ctxguard -G ctxguard
COPY --from=go-builder /out/ctxguard-proxy /usr/local/bin/ctxguard-proxy
COPY --from=ts-builder /src/package.json /app/package.json
COPY --from=ts-builder /src/dist /app/dist
COPY --from=ts-builder /src/node_modules /app/node_modules
RUN ln -sf /app/dist/cli.js /usr/local/bin/ctxguard

ENV NODE_ENV=production \
    CTXGUARD_UPSTREAM_URL=https://api.anthropic.com
EXPOSE 4871
VOLUME ["/workspace"]
USER ctxguard

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:4871/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/ctxguard-proxy"]
CMD ["--listen", ":4871"]
