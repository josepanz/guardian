# Ejemplo: API Express con guardian

API mínima con `@josepanz/guardian-express`: el mismo pipeline que NestJS, como middlewares por ruta.

## Requisitos

- Node `^22.24.0 || >=24.24.0` y pnpm; el auth-server de `docker compose` en `http://localhost:3000`.

## Correr

```bash
cd node && pnpm install
pnpm --filter example-node-express build
pnpm --filter example-node-express start      # puerto 4001
```

Variables (leídas en `src/main.ts`): `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE`, `CAPTCHA_SECRET` (secreta del sitio, solo por entorno) y `PORT`.

## Rutas

- `GET /health`: sin autenticación.
- `GET /orders`: permiso `orders:read`.
- `GET /reports`: `anyOf` permiso o scope `reports:read`.
- `POST /orders/refund`: step-up MFA (401 RFC 9470).
- `POST /contact`: token de captcha en `X-Captcha-Token`, verificado contra `siteverify`.

Express no tiene deny por defecto global: cada ruta protegida monta su middleware; una política vacía deniega.

## Fuera del monorepo

Reemplazar `workspace:*` por la versión publicada y configurar GitHub Packages (ver `docs/install-node.md`).

## Producción

Este ejemplo es mínimo a propósito. En producción, agregá rate limiting delante de las rutas protegidas (por ejemplo, `express-rate-limit` o el límite del API gateway o ingress), además de TLS y los proxies de confianza (`trust proxy`).
