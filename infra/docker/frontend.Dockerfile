# Frontend compilé puis servi par nginx (pas de serveur Node en production).
# Contexte de build : racine du dépôt (monorepo npm workspaces, lockfile unique).
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY backend/package.json ./backend/package.json
COPY frontend/package.json ./frontend/package.json
COPY cloudflare/workers/ai-gateway/package.json ./cloudflare/workers/ai-gateway/package.json
COPY cloudflare/workers/wazuh-proxy/package.json ./cloudflare/workers/wazuh-proxy/package.json
COPY cloudflare/workers/ota-distributor/package.json ./cloudflare/workers/ota-distributor/package.json
RUN npm ci -w @defensecompliance/frontend
COPY frontend ./frontend
RUN npm run build -w @defensecompliance/frontend

FROM nginx:1.27-alpine
COPY --from=build /app/frontend/dist /usr/share/nginx/html
COPY infra/docker/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
