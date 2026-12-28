# Stage 1: Build TypeScript
FROM node:24-alpine AS builder
WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# Stage 2: Production runtime
FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=8080
ENV SQLITE_PATH=/app/data/sentinelcti.db

COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=builder /app/dist ./dist

RUN addgroup -S sentinel && adduser -S sentinel -G sentinel \
    && mkdir -p /app/data \
    && chown -R sentinel:sentinel /app

USER sentinel
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O - http://127.0.0.1:8080/api/health || exit 1

CMD ["node", "--max-old-space-size=512", "dist/server.js"]
