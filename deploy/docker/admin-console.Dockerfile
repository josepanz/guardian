# syntax=docker/dockerfile:1.7
# admin-console: build de Vite y nginx no-root sirviendo estaticos con la CSP (misma politica que login-ui).
# La sesion es BFF: nginx reenvia /oauth2 y /v1 al auth-server en el mismo origen. Contexto: raiz del repo.
ARG NODE_VERSION=24.24.0
ARG NODE_IMAGE=node:${NODE_VERSION}-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6

FROM ${NODE_IMAGE} AS deps
ENV PNPM_HOME=/pnpm CI=true HUSKY=0
ENV PATH=$PNPM_HOME:$PATH
RUN corepack enable pnpm
WORKDIR /repo/node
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

FROM deps AS build
COPY node/tsconfig.base.json ./
COPY node/packages/core packages/core
COPY node/packages/react packages/react
COPY node/apps/admin-console apps/admin-console
# `vite build` agrega el link de /theme/custom.css (csp.ts); la CSP la arma nginx al arrancar. Sin `tsc` aparte: el CI ya tipa.
RUN pnpm --filter "@josepanz/guardian-admin-console^..." run build \
    && pnpm --filter @josepanz/guardian-admin-console exec vite build

FROM ${NGINX_IMAGE} AS runtime
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardian-admin-console" \
      org.opencontainers.image.description="Consola de administracion de guardian" \
      org.opencontainers.image.source="https://github.com/josepanz/guardian" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV AUTH_SERVER_UPSTREAM=http://auth-server:3000 \
    GUARDIAN_CSP_FRAME_SRC="'none'"
# CSP por entorno: guardian-csp.envsh valida GUARDIAN_CSP_{FONT,STYLE,IMG}_ORIGINS y el entrypoint de
# nginx renderiza las plantillas con envsubst en conf.d (tmpfs/emptyDir: la raiz sigue de solo lectura).
COPY --chmod=0755 deploy/docker/nginx/guardian-csp.envsh /docker-entrypoint.d/15-guardian-csp.envsh
COPY deploy/docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY deploy/docker/nginx/security-headers.conf.template /etc/nginx/templates/guardian/security-headers.conf.template
COPY deploy/docker/nginx/theme-config.json.template /etc/nginx/templates/guardian/theme-config.json.template
COPY --from=build /repo/node/apps/admin-console/dist /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
