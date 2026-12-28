# Build context must be the repo root.
# Prefer deploy/compose/Dockerfile.api for production Compose/CI images.
FROM golang:1.26.12-alpine3.24 AS subfinder-builder

RUN apk update && apk upgrade --no-cache && \
    apk add --no-cache ca-certificates git

# Fetch the pinned source and restore the version tag for Go build metadata.
RUN subfinder_version=v2.14.0 && \
    subfinder_commit=0ed1b0b622fd94ac96877af3a7082117fca60772 && \
    git init --quiet /src && \
    git -C /src fetch --depth 1 https://github.com/projectdiscovery/subfinder.git "$subfinder_commit" && \
    git -C /src checkout --quiet --detach FETCH_HEAD && \
    test "$(git -C /src rev-parse HEAD)" = "$subfinder_commit" && \
    git -C /src tag "$subfinder_version" "$subfinder_commit"

WORKDIR /src/cmd/subfinder
RUN go get \
      github.com/projectdiscovery/utils@v0.11.12 \
      golang.org/x/crypto@v0.60.0 \
      golang.org/x/net@v0.64.0 \
      golang.org/x/sys@v0.50.0 \
      github.com/cloudflare/circl@v1.6.3 \
      github.com/andybalholm/brotli@v1.2.7 \
      github.com/klauspost/compress@v1.20.2 && \
    go mod tidy && \
    go list -m all > /tmp/subfinder-modules && \
    ! grep -q '^golang.org/x/crypto/openpgp ' /tmp/subfinder-modules && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /go/bin/subfinder . && \
    go version -m /go/bin/subfinder > /tmp/subfinder-build-info && \
    grep -Eq 'go1[.]26[.]12$' /tmp/subfinder-build-info && \
    grep -Eq 'golang[.]org/x/net[[:space:]]+v0[.]64[.]0([[:space:]]|$)' /tmp/subfinder-build-info && \
    grep -Eq 'github.com/andybalholm/brotli[[:space:]]+v1[.]2[.]7([[:space:]]|$)' /tmp/subfinder-build-info && \
    grep -Eq 'github.com/klauspost/compress[[:space:]]+v1[.]20[.]2([[:space:]]|$)' /tmp/subfinder-build-info

FROM node:22.24.0-slim

WORKDIR /app

RUN DEBIAN_FRONTEND=noninteractive apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    tini \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r nodejs -g 1001 \
    && useradd -r -u 1001 -g nodejs nodejs

COPY --from=subfinder-builder /go/bin/subfinder /usr/local/bin/subfinder
RUN subfinder -version

RUN corepack enable && corepack prepare pnpm@11.28.8 --activate

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc ./
# The lockfile replaces glob 7 with this workspace shim.
COPY tools/glob-legacy-sync ./tools/glob-legacy-sync
COPY --chown=nodejs:nodejs packages ./packages
COPY --chown=nodejs:nodejs apps/api ./apps/api
COPY --chown=nodejs:nodejs apps/worker/package.json ./apps/worker/
COPY --chown=nodejs:nodejs apps/worker/src ./apps/worker/src

ENV NODE_ENV=production

RUN pnpm install --prod --frozen-lockfile --filter @tokentimer/api... --filter @tokentimer/worker... && \
    (pnpm audit --audit-level=high || true)

WORKDIR /app/apps/api

USER nodejs

EXPOSE 4000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "require('http').get('http://localhost:4000/', (res) => { process.exit(res.statusCode === 200 ? 0 : 1) })"

ENTRYPOINT ["/usr/bin/tini", "--"]

CMD ["node", "index.js"]
