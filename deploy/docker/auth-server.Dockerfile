# syntax=docker/dockerfile:1.7
# Imagen del auth-server. Multi-stage: deps -> build -> prune -> runtime (y `migrate` aparte).
# Contexto: raiz del repo.  docker build -f deploy/docker/auth-server.Dockerfile --target runtime .
ARG NODE_VERSION=24.24.0
# Imagenes base fijadas por version y digest (dependabot las actualiza).
ARG NODE_IMAGE=node:${NODE_VERSION}-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7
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
# Sin scripts: el `prisma generate` se hace explicito en `build`.
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --offline --frozen-lockfile --ignore-scripts

FROM deps AS build
COPY node/tsconfig.base.json ./
COPY node/packages/core packages/core
COPY node/packages/captcha-widget packages/captcha-widget
COPY node/packages/express packages/express
COPY node/apps/auth-server apps/auth-server
RUN pnpm --filter @josepanz/guardian-auth-server exec prisma generate \
    && pnpm --filter "@josepanz/guardian-auth-server..." run build

# 2) Solo dependencias de produccion, aisladas de la app.
FROM build AS prune
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN pnpm --filter @josepanz/guardian-auth-server deploy --prod --legacy /out \
    && gen="$(find /repo/node/node_modules/.pnpm -maxdepth 4 -type d -path '*@prisma+client*/node_modules/.prisma' | head -n1)" \
    && dest="$(find /out/node_modules/.pnpm -maxdepth 4 -type d -path '*@prisma+client*/node_modules/@prisma' | head -n1)/../.prisma" \
    && mkdir -p "$dest" && cp -R "$gen/." "$dest/" \
    && cp -R apps/auth-server/dist /out/dist

# 3) Imagen de migraciones (Job / servicio one-shot; nunca en el arranque del server).
FROM build AS migrate-deploy
RUN pnpm --filter @josepanz/guardian-auth-server deploy --legacy /out \
    && cp -R apps/auth-server/prisma /out/prisma

# Migraciones sobre el mismo distroless del runtime: sin shell, apt ni npm (Trivy limpio).
FROM ${RUNTIME_IMAGE} AS migrate
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardian-auth-server-migrate" \
      org.opencontainers.image.description="Migraciones de Prisma del auth-server de guardian" \
      org.opencontainers.image.source="https://github.com/josepanz/guardian" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV NODE_ENV=production
# distroless/cc trae glibc, libssl y ca-certificates (el motor de Prisma); solo se copia node.
COPY --from=base /usr/local/bin/node /nodejs/bin/node
WORKDIR /app
COPY --from=migrate-deploy --chown=65532:65532 /out/ ./
USER 65532:65532
ENTRYPOINT ["/nodejs/bin/node", "node_modules/prisma/build/index.js"]
CMD ["migrate", "deploy", "--schema", "prisma/schema.prisma"]

# 4) Runtime: distroless nonroot con el binario exacto de Node 24.24.0 (copiado de la imagen oficial).
#    Alternativa alpine no-root: --build-arg RUNTIME_IMAGE=node:24.24.0-alpine (ver docs/OPERATIONS.md).
FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardian-auth-server" \
      org.opencontainers.image.description="Servidor de autorizacion OAuth 2.1 / OIDC de guardian" \
      org.opencontainers.image.source="https://github.com/josepanz/guardian" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV NODE_ENV=production PORT=3000
COPY --from=base /usr/local/bin/node /nodejs/bin/node
WORKDIR /app
COPY --from=prune --chown=65532:65532 /out/node_modules ./node_modules
COPY --from=prune --chown=65532:65532 /out/package.json ./package.json
COPY --from=prune --chown=65532:65532 /out/dist ./dist
USER 65532:65532
EXPOSE 3000
# Distroless no trae shell ni curl: el healthcheck es el propio Node. Compatible con filesystem de solo lectura.
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["/nodejs/bin/node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health/live').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["/nodejs/bin/node", "dist/main.js"]
