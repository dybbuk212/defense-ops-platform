# Build en deux étapes : aucune devDependency dans l'image finale.
FROM node:20-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:20-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
# Utilisateur non privilégié
RUN useradd --system --uid 10001 --create-home defense
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY src/database/migrations ./dist/database/migrations
COPY src/database/seeds ./dist/database/seeds
COPY src/modules/reports/templates ./dist/modules/reports/templates
COPY src/modules/incidents/playbooks ./dist/modules/incidents/playbooks
RUN mkdir -p /app/var/reports && chown -R defense:defense /app/var
USER defense
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD node -e "fetch('http://127.0.0.1:4000/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/server.js"]
