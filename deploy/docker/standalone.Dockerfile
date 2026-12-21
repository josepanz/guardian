# syntax=docker/dockerfile:1.7
# guardian-standalone: UNA imagen, UN proceso, UN puerto, para un servicio web de free-tier (~512 MB).
# El auth-server sirve tambien login-ui y admin-console (SERVE_UI=true, mismo origen) y puede migrar y
# sembrar al arrancar (MIGRATE_ON_START / SEED_ON_START, apagados por defecto). Postgres y Redis son
# externos; no necesita volumenes. Contexto: raiz del repo.
#   docker build -f deploy/docker/standalone.Dockerfile --build-arg VERSION=1.0.0 -t guardian-standalone:1.0.0 .
# Las imagenes de varias piezas (auth-server, login-ui, admin-console, migrate) no cambian.
ARG NODE_VERSION=24.24.0
ARG NODE_IMAGE=node:${NODE_VERSION}-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7
# Runtime distroless (sin shell, apt ni npm), el mismo que la imagen del auth-server.
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM ${NODE_IMAGE} AS base
ENV PNPM_HOME=/pnpm CI=true HUSKY=0
ENV PATH=$PNPM_HOME:$PATH
RUN corepack enable pnpm \
    && apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /repo/node

# 1) Solo el lockfile: `pnpm fetch` llena el store y esta capa se reutiliza mientras no cambie.
FROM base AS deps
COPY node/pnpm-lock.yaml node/pnpm-workspace.yaml node/.npmrc node/package.json ./
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store pnpm fetch
COPY node/packages/core/package.json packages/core/
COPY node/packages/captcha-widget/package.json packages/captcha-widget/
COPY node/packages/nestjs/package.json packages/nestjs/
COPY node/packages/express/package.json packages/express/
COPY node/packages/client/package.json packages/client/
COPY node/packages/react/package.json packages/react/
COPY node/apps/auth-server/package.json apps/auth-server/
COPY node/apps/login-ui/package.json apps/login-ui/
COPY node/apps/admin-console/package.json apps/admin-console/
COPY examples/node-nestjs/package.json ../examples/node-nestjs/
COPY examples/node-express/package.json ../examples/node-express/
COPY examples/react-spa/package.json ../examples/react-spa/
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --offline --frozen-lockfile --ignore-scripts

# 2) Build: servidor y las dos UIs (Vite agrega el <link> de /theme/custom.css; la CSP la envia el servidor).
FROM deps AS build
COPY node/tsconfig.base.json ./
COPY node/packages/core packages/core
COPY node/packages/captcha-widget packages/captcha-widget
COPY node/packages/react packages/react
COPY node/packages/express packages/express
COPY node/apps/auth-server apps/auth-server
COPY node/apps/login-ui apps/login-ui
COPY node/apps/admin-console apps/admin-console
RUN pnpm --filter @josepanz/guardian-auth-server exec prisma generate \
    && pnpm --filter "@josepanz/guardian-auth-server..." run build
RUN pnpm --filter "@josepanz/guardian-login-ui^..." run build \
    && pnpm --filter @josepanz/guardian-login-ui exec vite build
RUN pnpm --filter "@josepanz/guardian-admin-console^..." run build \
    && pnpm --filter @josepanz/guardian-admin-console exec vite build

# 3) Dependencias de produccion del server, aisladas de la app.
FROM build AS prune
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN pnpm --filter @josepanz/guardian-auth-server deploy --prod --legacy /out \
    && gen="$(find /repo/node/node_modules/.pnpm -maxdepth 4 -type d -path '*@prisma+client*/node_modules/.prisma' | head -n1)" \
    && dest="$(find /out/node_modules/.pnpm -maxdepth 4 -type d -path '*@prisma+client*/node_modules/@prisma' | head -n1)/../.prisma" \
    && mkdir -p "$dest" && cp -R "$gen/." "$dest/" \
    && cp -R apps/auth-server/dist /out/dist \
    && mkdir -p /out/ui \
    && cp -R apps/login-ui/dist /out/ui/login \
    && cp -R apps/admin-console/dist /out/ui/admin

# 4) CLI de Prisma + migraciones para MIGRATE_ON_START (mismo arbol que la imagen `migrate`). Se precarga el
#    motor de migraciones en el build (best effort): si no hubiera red, se descarga al primer arranque.
FROM build AS migrate-deploy
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN pnpm --filter @josepanz/guardian-auth-server deploy --legacy /out \
    && cp -R apps/auth-server/prisma /out/prisma \
    && (cd /out && node node_modules/prisma/build/index.js --version > /dev/null || true)

# 5) Runtime: Node 24 slim, usuario no root, un solo proceso.
FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardian-standalone" \
      org.opencontainers.image.description="guardian en un solo servicio: auth-server con login-ui y admin-console (free-tier)" \
      org.opencontainers.image.source="https://github.com/josepanz/guardian" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
# distroless/cc trae glibc, libssl y ca-certificates (Prisma y TLS hacia Postgres/Redis); solo se copia node.
COPY --from=base /usr/local/bin/node /nodejs/bin/node
# PORT lo inyectan los PaaS (el server ya lo lee). Heap de V8 acotado para ~512 MB (el resto: motor de Prisma,
# buffers y pila); se sobreescribe con NODE_OPTIONS. Las migraciones y el seed al arrancar quedan APAGADOS.
ENV NODE_ENV=production \
    PORT=3000 \
    NODE_OPTIONS=--max-old-space-size=320 \
    SERVE_UI=true \
    UI_STATIC_DIR=/app/ui \
    MIGRATE_PRISMA_CLI=/opt/migrate/node_modules/prisma/build/index.js \
    MIGRATE_SCHEMA_PATH=/opt/migrate/prisma/schema.prisma
WORKDIR /app
COPY --from=prune --chown=65532:65532 /out/node_modules ./node_modules
COPY --from=prune --chown=65532:65532 /out/package.json ./package.json
COPY --from=prune --chown=65532:65532 /out/dist ./dist
COPY --from=prune --chown=65532:65532 /out/ui ./ui
COPY --from=migrate-deploy --chown=65532:65532 /out/ /opt/migrate/
USER 65532:65532
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health/live').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["/nodejs/bin/node", "dist/main.js"]
