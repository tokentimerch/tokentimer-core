FROM node:22.23.5-alpine3.23

# Explicit minimums stop stale build-cache layers from keeping older packages.
RUN apk update && apk upgrade --no-cache \
    && apk add --no-cache "libcrypto3>=3.5.10-r0" "libssl3>=3.5.10-r0" "zlib>=1.4-r0" \
    && apk info --exists "libcrypto3>=3.5.10-r0" "libssl3>=3.5.10-r0" "zlib>=1.4-r0" \
        "busybox>=1.37.0-r31" "busybox-binsh>=1.37.0-r31" "ssl_client>=1.37.0-r31"

WORKDIR /app

RUN addgroup -g 1001 -S tokentimer \
    && adduser -u 1001 -S tokentimer -G tokentimer \
    && corepack enable \
    && corepack prepare pnpm@11.28.8 --activate

ENV NODE_ENV=production

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc ./
# The lockfile replaces glob 7 with this workspace shim.
COPY tools/glob-legacy-sync ./tools/glob-legacy-sync
# Only the controller's one workspace dependency belongs in this runtime
# image. Copying every workspace package would retain unrelated manifests and
# make image inventory/scanning describe code the controller cannot execute.
COPY --chown=tokentimer:tokentimer packages/log-scrub ./packages/log-scrub
COPY --chown=tokentimer:tokentimer apps/k8s-controller ./apps/k8s-controller
# The controller reuses the canonical parser and its direct public-identity
# helpers without importing the API server or a generic Secret API.
COPY --chown=tokentimer:tokentimer apps/api/utils/secretMaterial.js ./apps/api/utils/secretMaterial.js
COPY --chown=tokentimer:tokentimer apps/api/services/certops/parser.js ./apps/api/services/certops/parser.js
COPY --chown=tokentimer:tokentimer apps/api/services/certops/identitySafety.js ./apps/api/services/certops/identitySafety.js
COPY --chown=tokentimer:tokentimer apps/api/services/certops/controllerObservationLimits.js ./apps/api/services/certops/controllerObservationLimits.js

# CI may install the Core workspace before this image build. COPY does not
# delete leaked node_modules, and Grype catalogs every remaining store entry.
RUN rm -rf /app/apps/k8s-controller/node_modules /app/packages/log-scrub/node_modules \
    && pnpm install --prod --frozen-lockfile --filter @tokentimer/k8s-controller... \
    && js_yaml_store="$(find /app/node_modules/.pnpm -maxdepth 1 -type d -name 'js-yaml@*' | sed 's|.*/||' | sort)" \
    && test "$js_yaml_store" = "js-yaml@4.3.2" \
    && rm -f package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc \
    && corepack disable \
    && rm -rf /root/.cache/node/corepack /root/.cache/pnpm /root/.local/share/pnpm \
      /usr/local/lib/node_modules/corepack /usr/local/lib/node_modules/npm \
    && rm -f /usr/local/bin/corepack /usr/local/bin/npm /usr/local/bin/npx \
      /usr/local/bin/pnpm /usr/local/bin/pnpx

WORKDIR /app/apps/k8s-controller

USER tokentimer

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "const rawPort=process.env.CERTOPS_HEALTH_PORT || 8080;const port=Number(rawPort);if(!Number.isInteger(port)||port<1||port>65535||String(rawPort).trim()!==String(port))process.exit(1);require('http').get({host:'127.0.0.1',port,path:'/healthz'},(res)=>process.exit(res.statusCode===200?0:1)).on('error',()=>process.exit(1))"

CMD ["node", "src/index.js"]
