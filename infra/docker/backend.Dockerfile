# Build en deux étapes depuis la racine du dépôt (monorepo npm workspaces :
# un seul package-lock.json à la racine, installé avec npm ci -w backend).
# Contexte de build : racine du dépôt (voir docker-compose.yml).
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json ./backend/package.json
COPY frontend/package.json ./frontend/package.json
COPY cloudflare/workers/ai-gateway/package.json ./cloudflare/workers/ai-gateway/package.json
COPY cloudflare/workers/wazuh-proxy/package.json ./cloudflare/workers/wazuh-proxy/package.json
COPY cloudflare/workers/ota-distributor/package.json ./cloudflare/workers/ota-distributor/package.json
RUN npm ci -w @defensecompliance/backend
COPY backend/tsconfig.json ./backend/tsconfig.json
COPY backend/src ./backend/src
RUN npm run build -w @defensecompliance/backend

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
# Utilisateur non privilégié
RUN useradd --system --uid 10001 --create-home defense
COPY package.json package-lock.json ./
COPY backend/package.json ./backend/package.json
COPY frontend/package.json ./frontend/package.json
COPY cloudflare/workers/ai-gateway/package.json ./cloudflare/workers/ai-gateway/package.json
COPY cloudflare/workers/wazuh-proxy/package.json ./cloudflare/workers/wazuh-proxy/package.json
COPY cloudflare/workers/ota-distributor/package.json ./cloudflare/workers/ota-distributor/package.json
RUN npm ci --omit=dev -w @defensecompliance/backend && npm cache clean --force
COPY --from=build /app/backend/dist ./backend/dist
COPY backend/src/database/migrations ./backend/dist/database/migrations
COPY backend/src/database/seeds ./backend/dist/database/seeds
COPY backend/src/modules/reports/templates ./backend/dist/modules/reports/templates
COPY backend/src/modules/incidents/playbooks ./backend/dist/modules/incidents/playbooks
RUN mkdir -p /app/var/reports && chown -R defense:defense /app/var
USER defense
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD node -e "fetch('http://127.0.0.1:4000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "backend/dist/server.js"]
