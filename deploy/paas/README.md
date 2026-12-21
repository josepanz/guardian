# Despliegue en un solo servicio (PaaS)

Manifiestos de ejemplo para correr guardian como **una sola imagen** (`guardian-standalone`) en un servicio web de
un PaaS con plan gratuito o barato (~512 MB, un puerto, sin volumen). Guía completa, variables y límites:
[`docs/guide/01-instalacion.md`](../../docs/guide/01-instalacion.md), sección «Despliegue en un solo servicio
(free-tier)».

| Archivo            | Plataforma                                                                       |
| ------------------ | -------------------------------------------------------------------------------- |
| `render.yaml`      | Render (Blueprint, servicio web desde imagen)                                    |
| `fly.toml.example` | Fly.io (copiar a `fly.toml`)                                                     |
| este README        | Railway y Koyeb: sin archivo, se configuran en el panel con las mismas variables |

Nada de acá es real: la imagen es `ghcr.io/josepanz/guardian-standalone` (el tag de `render.yaml` y `fly.toml.example`
lo actualiza solo cada release estable), los dominios son `example.com` y los valores secretos se cargan en el panel de cada plataforma, nunca en el repositorio.

## Variables mínimas (todas las plataformas)

| Variable                                                  | Valor                                                                |
| --------------------------------------------------------- | -------------------------------------------------------------------- |
| `NODE_ENV`                                                | `production`                                                         |
| `ISSUER_URL`, `LOGIN_UI_URL`, `ADMIN_CONSOLE_URL`         | la misma URL https del servicio, sin barra final                     |
| `GUARDIAN_DATABASE_URL`                                   | Postgres externo con `sslmode=require` y `connection_limit=5`        |
| `MIGRATE_DATABASE_URL`                                    | conexión directa (solo si la anterior pasa por un pooler)            |
| `GUARDIAN_ROOT_V1` + `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION` | `openssl rand -hex 32` y `true`                                      |
| `MIGRATE_ON_START`                                        | `true`                                                               |
| `SEED_ON_START` + `GUARDIAN_SEED_*`                       | primer arranque: `true`, correo y contraseña del admin, confirmación |
| `TRUSTED_PROXIES`                                         | rango del balanceador **medido** (cap. 3.20); vacío = IP compartida  |

El puerto lo inyecta la plataforma con `PORT`; el servidor lo lee solo.

## Railway

1. _New Project → Deploy from Docker Image_ con `ghcr.io/josepanz/guardian-standalone:<versión>` (la última de las releases).
2. En _Variables_ cargá las de la tabla. No agregues el plugin de Postgres de Railway si usás uno externo; si usás
   el de Railway, su URL interna ya es directa y `MIGRATE_DATABASE_URL` no hace falta.
3. En _Settings → Networking_ generá el dominio, ponelo en `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` y
   redesplegá. Health check: `/health/live`.

## Koyeb

1. _Create Service → Docker_ con la misma imagen; tipo _Web service_, puerto `3000` (o el de `PORT`).
2. Variables de entorno de la tabla (los secretos como _Secrets_ de Koyeb).
3. Health check HTTP en `/health/live`. Una sola instancia, sin escalado automático (sin Redis los contadores son
   por instancia).
