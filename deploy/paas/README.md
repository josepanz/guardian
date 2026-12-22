# Despliegue en un solo servicio (PaaS)

Manifiestos de ejemplo para correr guardian como **una sola imagen** (`guardian-standalone`) en un servicio web de
un PaaS con plan gratuito o barato (~512 MB, un puerto, sin volumen). Guía completa, variables y límites:
[`docs/guide/01-instalacion.md`](../../docs/guide/01-instalacion.md), sección «Despliegue en un solo servicio
(free-tier)».

| Archivo            | Plataforma                                                                       |
| ------------------ | -------------------------------------------------------------------------------- |
| `render.yaml`      | Render (Blueprint, servicio web desde imagen)                                    |
| `fly.toml.example` | Fly.io (copiar a `fly.toml`)                                                     |
| este README        | Railway y Koyeb: sin archivo (ver abajo), se configuran en el panel o con la CLI |

`render.yaml` es solo **un ejemplo más**: guardian corre en cualquier lugar que ejecute un contenedor. Para otros destinos
(Docker en un VPS, Kubernetes con Helm o kustomize, k3s, Rancher) ver «Elegí tu plataforma» en
[`docs/guide/01-instalacion.md`](../../docs/guide/01-instalacion.md); Netlify, Vercel y Cloudflare Pages **no** sirven para el servidor.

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

No hay en este repo un archivo de Railway: la imagen de un registro se elige en el panel (su `railway.json` configura
build y despliegue de servicios, no el origen de la imagen), así que son pasos:

1. _New Project → Deploy from Docker Image_ con `ghcr.io/josepanz/guardian-standalone:<versión>` (la última release;
   nunca `latest`). Si el paquete de ghcr es privado, cargá las credenciales del registro en _Settings → Source_.
2. _Variables_: las de la tabla de arriba. `GUARDIAN_ROOT_V1` y las contraseñas como variables del servicio (Railway
   no monta secretos como archivo, por eso `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true`). Notificaciones:
   `NOTIFY_SMS_PROVIDERS=none`, `NOTIFY_EMAIL_PROVIDERS=smtp`, `NOTIFY_EMAIL_FROM`, `SMTP_HOST`, `SMTP_PORT`.
3. **Base**: Postgres externo y gestionado (Supabase, Neon…) con `sslmode=require`; si preferís el plugin de Postgres de
   Railway, usá su URL **interna** en `GUARDIAN_DATABASE_URL` (conexión directa: no hace falta `MIGRATE_DATABASE_URL`).
4. _Settings → Networking → Generate Domain_ (o un dominio propio): poné esa URL en `ISSUER_URL`, `LOGIN_UI_URL` y
   `ADMIN_CONSOLE_URL` y redesplegá. _Settings → Deploy → Healthcheck Path_: `/health/live`.
5. **`TRUSTED_PROXIES`**: Railway no documenta un rango de entrada. Medilo con un servicio «echo» descartable y fijá un CIDR
   angosto (cap. 3.20 de la guía). Vacío es seguro pero todos los usuarios comparten el límite de intentos de login.
6. Verificá `https://<dominio>/health/ready` y `/.well-known/openid-configuration`; después `SEED_ON_START=false`.

Una réplica. Para más de una hace falta Redis (`GUARDIAN_REDIS_URL`).

## Koyeb

Koyeb permite crear el servicio con la CLI (`koyeb apps init` crea la app y el servicio; las banderas están en la
[referencia de la CLI](https://www.koyeb.com/docs/build-and-deploy/cli/reference)). Los secretos se crean aparte y se
referencian con `{{secret.NOMBRE}}`:

```bash
koyeb secrets create guardian-db-url --value 'postgresql://USUARIO:CLAVE@HOST:5432/DB?sslmode=require&connection_limit=5'
koyeb secrets create guardian-root-v1 --value "$(openssl rand -hex 32)"   # guardala también fuera de Koyeb
koyeb apps init guardian \
  --docker ghcr.io/josepanz/guardian-standalone:<versión> \
  --ports 3000:http --routes /:3000 --checks 3000:http:/health/live \
  --env NODE_ENV=production --env PORT=3000 \
  --env ISSUER_URL=https://guardian-example.koyeb.app \
  --env LOGIN_UI_URL=https://guardian-example.koyeb.app \
  --env ADMIN_CONSOLE_URL=https://guardian-example.koyeb.app \
  --env 'GUARDIAN_DATABASE_URL={{secret.guardian-db-url}}' \
  --env 'GUARDIAN_ROOT_V1={{secret.guardian-root-v1}}' --env MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true \
  --env MIGRATE_ON_START=true \
  --env NOTIFY_SMS_PROVIDERS=none --env NOTIFY_EMAIL_PROVIDERS=smtp \
  --env NOTIFY_EMAIL_FROM=no-reply@example.com --env SMTP_HOST=smtp.example.com
```

1. Con el dominio real que asigne Koyeb, actualizá las tres URL y redesplegá. Primer arranque: agregá `SEED_ON_START=true`,
   `GUARDIAN_SEED_TENANT_SLUG=platform`, `GUARDIAN_SEED_CONFIRM=platform`, `GUARDIAN_SEED_ADMIN_EMAIL` y la contraseña
   (como secreto); apagá `SEED_ON_START` después.
2. **`TRUSTED_PROXIES`**: medilo (cap. 3.20) y agregalo como variable; sin él los usuarios comparten el límite de login.
3. Una sola instancia y sin escalado automático (sin Redis los contadores son por instancia). Las banderas de la CLI cambian
   entre versiones: ante un error, `koyeb apps init --help` es la fuente.

> Estos pasos de Railway y Koyeb **no se ejecutaron** contra las plataformas reales desde este repositorio (no hay
> cuentas de prueba); las banderas de Koyeb se contrastaron con su referencia publicada.

## Otras plataformas

La imagen es la misma en todas: `ghcr.io/josepanz/guardian-standalone:<versión>`, puerto 3000 (`PORT`), health checks
`/health/live` (vivo) y `/health/ready` (listo), Postgres externo, las variables de la tabla y `TRUSTED_PROXIES` medido.
Northflank, Heroku (contenedores), Cloud Run, Azure Container Apps o App Runner siguen el mismo patrón (ver 3.20 para el
rango del proxy de cada una).
