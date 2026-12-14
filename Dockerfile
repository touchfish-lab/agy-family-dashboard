FROM node:22-alpine AS builder
WORKDIR /app
RUN corepack enable

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY apps/server-core/package.json apps/server-core/
COPY apps/server-node/package.json apps/server-node/
COPY apps/worker/package.json apps/worker/
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile

COPY apps/server-core apps/server-core
COPY apps/server-node apps/server-node
COPY apps/web apps/web
RUN pnpm --filter @agyfd/server-core build \
 && pnpm --filter @agyfd/server-node build \
 && pnpm --filter @agyfd/web build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787
ENV AGYFD_DB_PATH=/data/agyfd.db
ENV AGYFD_WEB_DIR=/app/apps/web/dist
ARG AGYFD_BUILD_VERSION=0.1.0
ENV AGYFD_BUILD_VERSION=$AGYFD_BUILD_VERSION

RUN mkdir -p /data && chown node:node /data

COPY --from=builder /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/apps/server-core/package.json ./apps/server-core/
COPY --from=builder /app/apps/server-core/node_modules ./apps/server-core/node_modules
COPY --from=builder /app/apps/server-core/dist ./apps/server-core/dist
COPY --from=builder /app/apps/server-node/package.json ./apps/server-node/
COPY --from=builder /app/apps/server-node/node_modules ./apps/server-node/node_modules
COPY --from=builder /app/apps/server-node/dist ./apps/server-node/dist
COPY --from=builder /app/apps/web/dist ./apps/web/dist

USER node
VOLUME ["/data"]
EXPOSE 8787
CMD ["node", "apps/server-node/dist/index.js"]
