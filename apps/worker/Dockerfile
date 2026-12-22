FROM node:22.24.0-alpine3.24

# Explicit minimums stop stale build-cache layers from keeping older packages.
RUN apk update && apk upgrade --no-cache \
    && apk add --no-cache "libcrypto3>=3.5.9-r1" "libssl3>=3.5.9-r1" "zlib>=1.3.2-r1" \
    && apk info --exists "libcrypto3>=3.5.9-r1" "libssl3>=3.5.9-r1" "zlib>=1.3.2-r1" \
        "busybox>=1.37.0-r35" "busybox-binsh>=1.37.0-r35" "ssl_client>=1.37.0-r35"

WORKDIR /app

# Create non-root user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

# Enable pnpm via corepack
RUN corepack enable && corepack prepare pnpm@11.28.8 --activate

# Ensure production mode
ENV NODE_ENV=production

# Copy workspace config, root package.json, and lockfile from repo root
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml .npmrc ./
# The lockfile replaces glob 7 with this workspace shim.
COPY tools/glob-legacy-sync ./tools/glob-legacy-sync

# Copy workspace packages and the worker app. --chown instead of a later
# `RUN chown -R /app`, which duplicated source + node_modules into a second
# layer. node_modules stays root-owned; the worker only reads it at runtime.
COPY --chown=nodejs:nodejs packages ./packages
COPY --chown=nodejs:nodejs apps/worker ./apps/worker
COPY --chown=nodejs:nodejs apps/api/services/certops ./apps/api/services/certops
COPY --chown=nodejs:nodejs apps/api/services/operator ./apps/api/services/operator
COPY --chown=nodejs:nodejs apps/api/services/credentials ./apps/api/services/credentials
COPY --chown=nodejs:nodejs apps/api/services/rbac.js ./apps/api/services/rbac.js
COPY --chown=nodejs:nodejs apps/api/src/shared/retiredCertificateAlerts.js ./apps/api/src/shared/retiredCertificateAlerts.js
COPY --chown=nodejs:nodejs apps/api/src/shared/contactGroupPluralWrites.js ./apps/api/src/shared/contactGroupPluralWrites.js
COPY --chown=nodejs:nodejs apps/api/src/shared/contactGroups.js ./apps/api/src/shared/contactGroups.js
COPY --chown=nodejs:nodejs apps/api/src/shared/replaceAssetContactGroups.js ./apps/api/src/shared/replaceAssetContactGroups.js
COPY --chown=nodejs:nodejs apps/api/utils/secretMaterial.js ./apps/api/utils/secretMaterial.js
COPY --chown=nodejs:nodejs apps/api/services/audit.js ./apps/api/services/audit.js
COPY --chown=nodejs:nodejs apps/api/utils/logger.js ./apps/api/utils/logger.js
COPY --chown=nodejs:nodejs apps/api/utils/request-context.js ./apps/api/utils/request-context.js
COPY --chown=nodejs:nodejs apps/api/config/runtime-labels.js ./apps/api/config/runtime-labels.js
COPY --chown=nodejs:nodejs apps/api/db/database.js ./apps/api/db/database.js

# Install production dependencies using frozen lockfile
RUN pnpm install --prod --frozen-lockfile --filter @tokentimer/worker...

# API service imports resolve their dependencies through the worker workspace.
RUN ln -s ../worker/node_modules /app/apps/api/node_modules

# Set working directory to worker
WORKDIR /app/apps/worker

USER nodejs

# Default command (overridden by tests/orchestration)
CMD ["node", "-e", "console.log('worker container ready')"]
