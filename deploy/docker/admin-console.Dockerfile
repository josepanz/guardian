# syntax=docker/dockerfile:1.7
# admin-console: nginx no-root con la misma CSP que login-ui. La consola esta en esqueleto hasta la
# oleada 12: hoy sirve una pagina de marcador; cuando exista el build de Vite, se reemplaza el COPY.
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6

FROM ${NGINX_IMAGE} AS runtime
ARG VERSION=0.0.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="guardian-admin-console" \
      org.opencontainers.image.description="Consola de administracion de guardian" \
      org.opencontainers.image.source="https://github.com/josepanz/guardian" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV AUTH_SERVER_UPSTREAM=http://auth-server:3000
COPY deploy/docker/nginx/security-headers.conf /etc/nginx/guardian/security-headers.conf
COPY deploy/docker/nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY deploy/docker/nginx/admin-console-placeholder.html /usr/share/nginx/html/index.html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
