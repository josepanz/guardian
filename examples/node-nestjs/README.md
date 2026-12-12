# Ejemplo: API NestJS con guardian

API mínima protegida con `@josepanz/guardian-nestjs`. Valida los tokens del auth-server con su JWKS remota.

## Requisitos

- Node `^22.24.0 || >=24.24.0` y pnpm.
- El auth-server levantado (por defecto `http://localhost:3000`, el de `docker compose`).

## Correr

```bash
cd node && pnpm install
pnpm --filter example-node-nestjs build
GUARDIAN_ISSUER=http://localhost:3000 pnpm --filter example-node-nestjs start
```

Variables (se leen en `app.module.ts` y `main.ts`, no en la librería): `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE` (default `<issuer>/v1/client`), `PORT` (default 4000) y, para la API key, `GUARDIAN_VALIDATOR_ID` / `GUARDIAN_VALIDATOR_SECRET` (API Client de este servicio con el scope `credentials:verify`) y `GUARDIAN_API_KEY_PREFIX` (default `gdn`).

## Rutas

| Ruta                 | Exigencia                                                    |
| -------------------- | ------------------------------------------------------------ |
| `GET /health`        | `@Public()`                                                  |
| `GET /orders`        | permiso `orders:read` (usuario)                              |
| `GET /reports`       | `anyOf`: permiso `reports:read` o scope `reports:read`       |
| `GET /exports`       | API key GAK-1 (`x-api-key`) con el scope `exports:read`      |
| `GET /orders/refund` | step-up `acr` MFA y `max_age` 900 (401 RFC 9470 si no llega) |

### API key GAK-1

El integrador envía su key en `x-api-key`. El servicio no conoce la master key: pregunta al auth-server con `POST /v1/credentials/verify` (caché de hasta 60 s invalidable por el feed de revocaciones; ver `spec/CREDENTIAL-VERIFY.md`). Si el auth-server no responde, la request se rechaza.

```bash
curl -H "x-api-key: $API_KEY" http://localhost:4000/exports
```

Una ruta sin declaración responde 403 aunque el token sea válido (fallo cerrado).

```bash
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d scope=reports:read \
  http://localhost:3000/oauth2/token | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" http://localhost:4000/reports
```

## Fuera del monorepo

Reemplazar `workspace:*` por la versión publicada y configurar GitHub Packages (ver `docs/install-node.md`).
