# 1. Instalación

Este capítulo explica cómo levantar guardian en cada ambiente: local con Docker Compose, contenedores sueltos y Kubernetes (kustomize `dev`, `qa` y `prod`). La base de datos tiene su propio capítulo: [2. Base de datos](02-base-de-datos.md). Todas las variables de entorno están en [3. Configuración](03-configuracion.md).

## Mapa de componentes

| Componente      | Imagen                                                              | Puerto  | Estado                                                                       |
| --------------- | ------------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------- |
| `auth-server`   | `ghcr.io/josepanz/guardian-auth-server` (distroless, usuario 65532) | 3000    | Sin estado propio: todo va a PostgreSQL                                      |
| `migrate`       | `ghcr.io/josepanz/guardian-auth-server-migrate`                     | Ninguno | One-shot: corre `prisma migrate deploy`                                      |
| `login-ui`      | `ghcr.io/josepanz/guardian-login-ui` (nginx)                        | 8080    | Estática, hace de proxy hacia el auth-server                                 |
| `admin-console` | `ghcr.io/josepanz/guardian-admin-console` (nginx)                   | 8080    | Estática, proxy same-origin hacia el auth-server                             |
| PostgreSQL      | Gestionado o contenedor                                             | 5432    | Todo lo persistente                                                          |
| Redis           | Gestionado o contenedor                                             | 6379    | Opcional: rate limit compartido, feed de revocaciones, contadores de captcha |

```mermaid
flowchart LR
  user["Navegador"] --> ing["Ingress / TLS"]
  app["Tu aplicación o API"] --> ing
  ing --> login["login-ui"]
  ing --> admin["admin-console"]
  ing --> auth["auth-server"]
  login -->|"proxy AUTH_SERVER_UPSTREAM"| auth
  admin -->|"proxy AUTH_SERVER_UPSTREAM"| auth
  auth --> pg[("PostgreSQL")]
  auth -.->|"opcional"| redis[("Redis")]
  mig["Job migrate"] --> pg
  cron["CronJobs de mantenimiento"] --> pg
  auth -.-> notif["SMTP / SMS"]
  kek["Master key: env, file o KEK externa"] -.-> auth
```

Sin Redis el auth-server funciona: el rate limit queda en memoria por pod (con un warning) y el feed de revocaciones no se comparte entre réplicas. En producción con más de un pod conviene Redis.

## Compose local

El `docker-compose.yml` de la raíz define dos perfiles. Todos los secretos son placeholders de desarrollo.

```bash
cp .env.example .env   # cambiar POSTGRES_PASSWORD y GUARDIAN_ROOT_V1
docker compose --profile core up -d --build   # postgres, redis, mailpit, migrate y auth-server
docker compose --profile full up -d --build   # core + login-ui (:5174) y admin-console (:5175)
curl -fsS http://127.0.0.1:3000/health/ready
docker compose --profile full down -v         # baja todo y borra el volumen de la base
```

- `migrate` corre una vez y el auth-server arranca solo si terminó bien (`service_completed_successfully`). Las migraciones nunca corren al arrancar el server.
- Mailpit recibe los correos en `http://127.0.0.1:8025` (el compose configura `NOTIFY_EMAIL_PROVIDERS=smtp`, `SMTP_HOST=mailpit`).
- Los puertos se publican solo en `127.0.0.1`.
- `GUARDIAN_ROOT_V1` es la master key de desarrollo (32 bytes en hex). Generá la tuya con `openssl rand -hex 32`.
- Para personalizar el tema sin reconstruir la imagen, montá un `custom.css` (hay un ejemplo comentado en el compose y el contrato está en [THEMING](../THEMING.md)).

## Docker suelto

Las cuatro imágenes se construyen desde la raíz del repo:

```bash
docker build -f deploy/docker/auth-server.Dockerfile --target runtime -t guardian-auth-server .
docker build -f deploy/docker/auth-server.Dockerfile --target migrate -t guardian-auth-server-migrate .
docker build -f deploy/docker/login-ui.Dockerfile -t guardian-login-ui .
docker build -f deploy/docker/admin-console.Dockerfile -t guardian-admin-console .
```

Secuencia mínima con una red propia (la base y Redis pueden ser externos):

```bash
docker network create guardian
# 1) Migraciones (one-shot). El ENTRYPOINT es prisma y el CMD "migrate deploy".
docker run --rm --network guardian \
  -e GUARDIAN_DATABASE_URL='postgresql://guardian:CAMBIAR@db.example.internal:5432/guardian?schema=guardian' \
  guardian-auth-server-migrate

# 2) Server
docker run -d --name auth --network guardian -p 3000:3000 --read-only --cap-drop ALL \
  -e NODE_ENV=production \
  -e ISSUER_URL=https://auth.example.com \
  -e LOGIN_UI_URL=https://login.example.com \
  -e ADMIN_CONSOLE_URL=https://admin.example.com \
  -e GUARDIAN_DATABASE_URL='postgresql://guardian:CAMBIAR@db.example.internal:5432/guardian?schema=guardian' \
  -e GUARDIAN_REDIS_URL=redis://redis.example.internal:6379 \
  -e MASTER_KEY_PROVIDER=file -e MASTER_KEY_FILES=1:/run/secrets/master/v1 \
  -v /ruta/segura/master:/run/secrets/master:ro \
  guardian-auth-server

# 3) UIs (necesitan AUTH_SERVER_UPSTREAM)
docker run -d --name login-ui --network guardian -p 5174:8080 \
  -e AUTH_SERVER_UPSTREAM=http://auth:3000 guardian-login-ui
docker run -d --name admin-ui --network guardian -p 5175:8080 \
  -e AUTH_SERVER_UPSTREAM=http://auth:3000 guardian-admin-console
```

Notas de las imágenes:

- El runtime del auth-server es distroless sin shell. El healthcheck es el propio Node contra `/health/live`. Para depurar, construí aparte con `--build-arg RUNTIME_IMAGE=node:24.24.0-alpine`.
- Las imágenes de las UIs arman la CSP al arrancar con `GUARDIAN_CSP_STYLE_ORIGINS`, `GUARDIAN_CSP_FONT_ORIGINS` y `GUARDIAN_CSP_IMG_ORIGINS` (orígenes `https://host[:puerto]` separados por espacios, hasta 20, sin comodines). Un origen inválido hace fallar el arranque del contenedor.
- Tags: usá siempre un tag de versión explícito, nunca `latest`.

## Kubernetes

La base está en `deploy/k8s/base` y los overlays en `deploy/k8s/overlays/{dev,qa,prod}`.

| Recurso (base)                                                               | Qué hace                                                                                                                                                                                                                                  |
| ---------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth-server.yaml`                                                           | Deployment y Service. Probes `startup`, `liveness` (`/health/live`) y `readiness` (`/health/ready`), spread por zona, contexto de seguridad restrictivo. Toma la configuración de `ConfigMap/guardian-config` y `Secret/guardian-secrets` |
| `hpa.yaml`                                                                   | HPA por CPU 70 % y memoria 80 %, 2 a 6 réplicas (los overlays lo ajustan)                                                                                                                                                                 |
| `pdb.yaml`                                                                   | `minAvailable: 1`                                                                                                                                                                                                                         |
| `migrate-job.yaml`                                                           | Job `guardian-migrate` con la imagen `migrate`, solo con `GUARDIAN_DATABASE_URL`                                                                                                                                                          |
| `components/seed` (opcional)                                                 | Job `guardian-seed` con la CLI `guardian-seed` (tenant de plataforma y primer administrador); se activa por overlay. Ver el primer arranque                                                                                               |
| `cronjobs.yaml`                                                              | `guardian-purge` (cada hora, `maintenance.js purge`) y `guardian-master-keys-retire` (diario, `maintenance.js master-keys-sync`)                                                                                                          |
| `ui.yaml`, `ui-theme.yaml`                                                   | login-ui y admin-console; `ConfigMap/guardian-ui-csp` (orígenes de la CSP) y un ConfigMap de `custom.css` por UI                                                                                                                          |
| `networkpolicy.yaml`                                                         | default-deny, DNS y entrada al auth-server solo desde las UIs y el ingress controller. Ajustá los egress a tu base, Redis y SMTP                                                                                                          |
| `ingress.example.yaml`, `externalsecret.example.yaml`, `secret.example.yaml` | Ejemplos que no se aplican tal cual (ver abajo)                                                                                                                                                                                           |

Qué cambia cada overlay:

| Overlay | Namespace       | Tag de imagen       | Réplicas (HPA) | Master key                                                                              | Otros                                     |
| ------- | --------------- | ------------------- | -------------- | --------------------------------------------------------------------------------------- | ----------------------------------------- |
| `dev`   | `guardian-dev`  | `beta`              | 1 (1 a 2)      | `env`                                                                                   | `NODE_ENV=development`, `LOG_LEVEL=debug` |
| `qa`    | `guardian-qa`   | `next`              | 2 (2 a 4)      | `env` con `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true`                                     | Recursos más altos                        |
| `prod`  | `guardian-prod` | Lo fija el pipeline | 3 (3 a 10)     | `file`: `MASTER_KEY_FILES=1:/run/secrets/master/v1` desde `Secret/guardian-master-keys` | Recursos 500m/512Mi a 2/1Gi               |

Despliegue manual (el pipeline `deploy.yml` hace lo mismo):

```bash
kubectl kustomize deploy/k8s/overlays/qa | less        # revisar siempre antes de aplicar
kubectl -n guardian-qa delete job guardian-migrate --ignore-not-found   # los Jobs son inmutables
kubectl apply -k deploy/k8s/overlays/qa
kubectl -n guardian-qa wait --for=condition=complete job/guardian-migrate --timeout=600s
kubectl -n guardian-qa rollout status deploy/guardian-auth-server
```

```mermaid
sequenceDiagram
  participant P as Pipeline
  participant K as Cluster
  participant J as Job migrate
  participant D as PostgreSQL
  participant A as auth-server
  P->>K: borra el Job anterior y aplica kustomize
  K->>J: crea guardian-migrate
  J->>D: prisma migrate deploy
  K->>A: rolling update con maxUnavailable 0
  A->>D: readiness en /health/ready
  P->>K: rollout status
```

Importante: durante el rolling conviven la versión vieja y la nueva del server, así que las migraciones tienen que ser compatibles hacia atrás (expand y después contract).

### Secretos

`Secret/guardian-secrets` lleva `GUARDIAN_DATABASE_URL`, `GUARDIAN_REDIS_URL` y, con provider `env`, `GUARDIAN_ROOT_V<n>`. `secret.example.yaml` tiene valores falsos y solo sirve en `dev`. En `qa` y `prod` crealos con External Secrets Operator (`externalsecret.example.yaml`, con Vault de ejemplo) o con sealed-secrets o sops, y descomentá la línea correspondiente en `kustomization.yaml`. En `prod` falta además `Secret/guardian-master-keys` con una clave por archivo (`v1`, `v2`...).

### Ingress y TLS

`ingress.example.yaml` es un ejemplo con cert-manager y dos hosts (auth y login). Copialo a `ingress.yaml`, ajustá los hosts a tus dominios y activá la línea comentada en `kustomization.yaml`. El TLS híbrido post-cuántico `X25519MLKEM768` se habilita en el controlador (hace falta OpenSSL 3.5 o superior), no en el manifiesto.

## PostgreSQL y Redis gestionados

- PostgreSQL 11 o superior por el `sha256()` nativo (el compose y la CI usan 17). Elegí topología y usuario según [2. Base de datos](02-base-de-datos.md).
- Para Redis usá `GUARDIAN_REDIS_URL` (`redis://` o `rediss://` con TLS). Si está vacía, no se usa Redis.
- El auth-server necesita conexión directa o un pooler en modo sesión. Detalles de pooler en el capítulo de base de datos.

## Migraciones

Siempre en un paso aparte del arranque:

| Dónde                   | Comando                                                                     |
| ----------------------- | --------------------------------------------------------------------------- |
| Imagen `migrate`        | `docker run --rm -e GUARDIAN_DATABASE_URL=... guardian-auth-server-migrate` |
| Kubernetes              | `Job/guardian-migrate`                                                      |
| Desde el repo (`node/`) | `pnpm --filter @josepanz/guardian-auth-server exec prisma migrate deploy`   |

`GUARDIAN_DATABASE_URL` es la variable propia; `DATABASE_URL` y `REDIS_URL` siguen aceptándose como fallback con un warning de deprecación. Para la migración 1.0 a 1.1, ver [13. Migración](13-migracion-1.0-a-1.1.md).

## Primer arranque

1. Migraciones aplicadas.
2. Master key disponible (sección siguiente). Sin ella el server no arranca.
3. Datos iniciales con **`guardian-seed`**, una CLI de la imagen del server (`node dist/cli/seed.js`, también `guardian-seed` si instalás el paquete). Crea el **tenant de plataforma** (por defecto `platform`), su fuente interna, el **primer administrador** (contraseña Argon2id, correo verificado), el rol `admin` con todo el catálogo de permisos (los de tenant y los de plataforma) y los clientes BFF de las UIs (`guardian-console` y `guardian-account`, con los orígenes de `ISSUER_URL`, `ADMIN_CONSOLE_URL` y `LOGIN_UI_URL`). Es **idempotente** y está pensada para correr como Job o servicio de una sola pasada:

   | Variable                                                             | Obligatoria       | Efecto                                                                                                                                                                                                            |
   | -------------------------------------------------------------------- | ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `GUARDIAN_SEED_ADMIN_EMAIL`                                          | sí                | Correo del primer administrador                                                                                                                                                                                   |
   | `GUARDIAN_SEED_ADMIN_PASSWORD` o `GUARDIAN_SEED_ADMIN_PASSWORD_FILE` | sí                | Contraseña (12 a 128 caracteres). **Sin valor por defecto, ni en desarrollo.** Preferí el archivo montado: no aparece en `env` ni en `ps`                                                                         |
   | `GUARDIAN_SEED_TENANT_SLUG`, `GUARDIAN_SEED_TENANT_NAME`             | no                | Tenant de plataforma (`platform` y `Platform` por defecto)                                                                                                                                                        |
   | `GUARDIAN_SEED_ADMIN_NAME`                                           | no                | Nombre visible (`Admin`)                                                                                                                                                                                          |
   | `GUARDIAN_SEED_FILE` o `--file <seed.json>`                          | no                | JSON `{ "tenant": {...}, "admin": { "email", "displayName", "passwordFile" }, "captchaSites": [...], "resources": [...] }`; las variables tienen precedencia                                                      |
   | `GUARDIAN_SEED_FILE_OPTIONAL`                                        | no                | `true`: si el archivo de `GUARDIAN_SEED_FILE` no existe, se sigue solo con las variables (el Job de k8s lo usa porque la clave `seed.json` del Secret es opcional). Un archivo presente e inválido sigue fallando |
   | `GUARDIAN_SEED_SECRETS_OUT` o `--secrets-out <archivo>`              | si hay altas      | Archivo (0600) donde van la sitekey y la secreta de los sitios de captcha **nuevos**; ver "Sitios de captcha declarativos"                                                                                        |
   | `GUARDIAN_SEED_CONFIRM` o `--confirm <slug>`                         | **en producción** | Debe ser **exactamente** el slug del tenant: evita sembrar una base equivocada                                                                                                                                    |

   Además necesita la configuración normal del server (`GUARDIAN_DATABASE_URL`, la master key y las URL, que se validan igual). `--dry-run` muestra qué haría sin escribir. La contraseña no se acepta por argumento de línea de comandos.

   ```bash
   # Docker suelto (después de las migraciones)
   docker run --rm --network guardian \
     -e GUARDIAN_DATABASE_URL='postgresql://guardian:CAMBIAR@postgres:5432/guardian?schema=guardian' \
     -e GUARDIAN_ROOT_V1=<hex> -e ISSUER_URL=https://auth.example.com \
     -e GUARDIAN_SEED_ADMIN_EMAIL=admin@example.com \
     -v "$PWD/seed-password:/run/secrets/seed-password:ro" \
     -e GUARDIAN_SEED_ADMIN_PASSWORD_FILE=/run/secrets/seed-password \
     --entrypoint /nodejs/bin/node ghcr.io/josepanz/guardian-auth-server:<tag> dist/cli/seed.js

   # Compose local: servicio opcional del perfil `seed`
   docker compose --profile core up -d
   GUARDIAN_SEED_ADMIN_EMAIL=admin@example.com GUARDIAN_SEED_ADMIN_PASSWORD='una-contraseña-larga-y-unica' \
     docker compose --profile seed run --rm seed
   ```

   En **Kubernetes** hay un componente opcional (`deploy/k8s/components/seed`) con el Job `guardian-seed` que monta la contraseña y el `seed.json` desde `Secret/guardian-seed` (claves `admin-password` y `seed.json`, ejemplo en `secret.example.yaml`) y usa el mismo ConfigMap y Secret que el server. Se activa desde un overlay con `components: [../../components/seed]`; en producción deja `GUARDIAN_SEED_CONFIRM` igual al slug.

   Qué garantiza: no pisa lo que ya existe (ni la contraseña), **no resucita** un tenant o un administrador con borrado lógico (falla con un código claro), completa en el rol `admin` los permisos que falten (por eso reejecutarlo tras actualizar le da al administrador los permisos nuevos) y todo cambio queda en la auditoría de datos con el actor `system:guardian-seed`. Varios Jobs a la vez se serializan con un advisory lock. La salida es solo estados y conteos; nunca la contraseña ni su hash. Códigos de salida: 0 ok, 1 error de ejecución, 2 configuración o uso inválido. Después del primer ingreso, enrolá el segundo factor del administrador (la consola exige MFA para lo sensible).

   **Sitios de captcha declarativos (`captchaSites`).** El `seed.json` puede declarar los sitios de captcha para GitOps; no hay tablas ni migraciones nuevas (la config sigue en `captcha_site.config`). La CLI exige la master key (la misma del server) porque sella con HMAC las respuestas de los riddles y la secreta.

   ```json
   {
     "captchaSites": [
       {
         "tenant": "platform",
         "name": "web",
         "allowedHosts": ["app.example.com"],
         "status": "active",
         "config": {
           "defaultLocale": "es",
           "riddles": [
             {
               "id": "capital",
               "prompts": { "es": "Capital de Francia?" },
               "answers": ["<respuesta>"]
             }
           ]
         }
       }
     ]
   }
   ```

   - **Identidad:** `(tenant, name)`; `tenant` por defecto es el de plataforma del seed. Si no existe se **crea** (sitekey y secreta como el alta de administración); si existe se **actualiza** `allowedHosts`, `status` y `config` **solo si cambian** (comparación canónica de lo almacenado: sin cambios no se escribe y `aud_version` no se mueve). Un sitio con borrado lógico **no se resucita**: falla con `SITE_DELETED` (exit 1; se restaura a propósito desde la API).
   - **`config`:** mismo esquema y misma semántica que el `PATCH` ([04b, 8.1](04b-api-administracion.md#81-editar-la-configuración-patch)): lo ausente se conserva; una pregunta existente **sin `answers` conserva sus respuestas**; `keepAnswers` usa las refs `r1..rN`. No se admite `gatewaySecret` (se carga por la API).
   - **Validación:** todos los sitios se validan antes de escribir; un error en cualquiera termina con **exit 2 sin escribir nada** (todo corre en una única transacción). Los mensajes son posiciones y códigos estables, nunca valores: `captchaSites[1].config: riddles.newNeedsAnswers`.
   - **Secretas:** las de un sitio **nuevo** nunca van a stdout ni al log: se escriben en el archivo de `GUARDIAN_SEED_SECRETS_OUT` / `--secrets-out` con la forma `{ "<tenant>/<name>": { "siteKey", "secret" } }`. El archivo se crea exclusivo con permisos `0600`; si ya existe se **mezcla** sin tocar las otras claves (si no es un objeto JSON, falla sin pisarlo). Si hay que crear un sitio y no hay destino, termina con **exit 2 antes de escribir nada** (no se pierde ninguna secreta). En sitios existentes no se rota nada. Se escribe dentro de la transacción: si falla, no se confirma ningún alta.
   - **Auditoría:** actor `system:guardian-seed` y motivo `guardian-seed` en `changed_reason` y `data_audit_log`, más el evento `admin.captcha-sites.create|update` de la cadena de auditoría (registrado tras confirmar).
   - **`--dry-run`:** lee la base y muestra `created` / `updated` / `unchanged` por sitio sin escribir ni emitir secretas. La salida son solo estados y conteos.
   - **Seguridad del archivo:** los riddles llevan las respuestas **en claro** en el `seed.json`. Debe vivir en un **Secret** (Vault, ExternalSecrets, sops), nunca en un ConfigMap. Tras la primera carga puedes **omitir `answers`** de las preguntas existentes: se conservan, y así la copia versionada en Git puede no tener respuestas. Si se pierde una secreta, se rota desde la consola.

   En compose, el servicio `seed` trae comentados el montaje del `seed.json` y del directorio de secretas; en Kubernetes el Job monta `seed.json` desde `Secret/guardian-seed` y escribe las secretas en el volumen `seed-out`. El flujo con Argo CD está en [12. Operación](12-operacion.md#gitops-con-argo-cd-seed-declarativo).

   **Recursos y permisos de aplicación declarativos (`resources`, oleada 18b).** El `seed.json` puede declarar las APIs del integrador con su catálogo y la asignación a roles del tenant de plataforma (la migración de la 18b ya creó las tablas):

   ```json
   {
     "resources": [
       {
         "identifier": "https://api.example.com",
         "name": "Orders API",
         "permissions": [
           "orders:write",
           {
             "key": "orders:read",
             "description": { "es": "Ver pedidos", "en": "View orders", "pt": "Ver pedidos" }
           }
         ],
         "roles": {
           "orders-clerk": ["orders:read"],
           "orders-admin": ["orders:read", "orders:write"]
         }
       }
     ]
   }
   ```

   Es **idempotente y solo agrega**: un recurso, permiso o asignación existente no se toca, nada se borra y un recurso con borrado lógico **no se resucita** (se restaura por la API). Un rol nombrado que no existe se crea como rol común. Las claves son las del catálogo de recurso (`^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$`) y `roles` solo acepta claves de ese mismo recurso; un error en cualquier entrada termina con **exit 2 sin escribir nada** (mensajes con posición y campo, nunca valores, p. ej. `seed.json resources[0].permissions: clave inválida`). La salida suma `resources: { resourcesCreated, permissionsAdded, grantsAdded }`.

   El seed **demo** del repo (`pnpm --filter @josepanz/guardian-auth-server db:seed`, con `SEED_ADMIN_EMAIL` y `SEED_ADMIN_PASSWORD`) sigue existiendo solo para desarrollo: crea el tenant `demo`, un cliente SPA, uno M2M y los tres perfiles de ejemplo, y no va en la imagen.

4. Verificación: `GET /health/ready` en 200, `GET /.well-known/openid-configuration` con el `issuer` esperado y login en la admin-console.

## Bootstrap de la master key

La master key (ROOT) es la raíz de toda derivación GKD-1 y de los envoltorios de secretos. Se elige con `MASTER_KEY_PROVIDER`. Sin custodia de la ROOT la base es inservible: respaldala por separado.

| Provider | Cómo se entrega                                                                        | Cuándo                                                                                          |
| -------- | -------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `env`    | `GUARDIAN_ROOT_V<n>` (hex de al menos 32 bytes) y opcionalmente `GUARDIAN_ROOT_STATES` | Desarrollo. En `NODE_ENV=production` se rechaza salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true` |
| `file`   | `MASTER_KEY_FILES=1:/ruta/v1,2:/ruta/v2`, un archivo por versión                       | Producción sin HSM: montá un Secret como archivo                                                |
| `pkcs11` | HSM (**roadmap**, fuera de alcance por ahora)                                          | Sin implementar: el arranque falla con un error claro (ver abajo)                               |
| `db`     | ROOT cifradas en la tabla `master_key_version` con una KEK externa                     | Producción con rotación por API y maker-checker                                                 |

```bash
openssl rand -hex 32     # una ROOT o una KEK de 32 bytes en hex
```

**PKCS#11 (ROOT y KEK en un HSM) es roadmap y no está implementado**, por decisión del dueño del proyecto. Con `MASTER_KEY_PROVIDER=pkcs11` el servidor **no arranca** y dice por qué, antes de tocar nada: `MASTER_KEY_PROVIDER=pkcs11 no está implementado todavía (HSM en el roadmap): usar env (solo desarrollo), file o db`. No hay fallback silencioso a otro provider. La KEK del provider `db` tampoco se puede leer de un HSM todavía (solo `GUARDIAN_KEK_FILES` o `GUARDIAN_KEK_V<n>`). Las librerías Node y Java conservan la clase `Pkcs11MasterKeyProvider` como contrato declarado: `load()` falla con `NOT_IMPLEMENTED`.

### Provider `db`

La KEK no se guarda nunca en la base. Se entrega por `GUARDIAN_KEK_FILES=1:/run/secrets/kek_v1` (recomendado) o `GUARDIAN_KEK_V<n>` (solo fuera de producción, salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`). Hay dos caminos:

- **Entorno nuevo:** con `MASTER_KEY_PROVIDER=db`, `GUARDIAN_KEK_FILES` y `GUARDIAN_MASTER_KEY_BOOTSTRAP=true` el primer pod crea la versión 1 con una ROOT aleatoria. Apagá el bootstrap después del primer arranque. Si la base no tiene versiones y el bootstrap está apagado, el arranque falla.
- **Migrar desde `env` o `file`:** con el entorno actual más la KEK, corré primero `node dist/cli/master-key-import.js --dry-run` y después `node dist/cli/master-key-import.js`. Es idempotente y no cambia las ROOT, solo las cifra en la base. Pasos completos y rollback en [MIGRATION-MASTER-KEY-DB](../MIGRATION-MASTER-KEY-DB.md).

La KEK se rota con `node dist/cli/kek-rewrap.js [--to-kek <n>] [--dry-run]`, que re-cifra todas las ROOT en una transacción (necesita la KEK vieja y la nueva montadas). Ambos CLI están en la imagen del server como `guardian-master-key-import` y `guardian-kek-rewrap` y solo imprimen versiones y conteos, nunca material. La rotación de ROOT por API se describe en [Rotación de la master key](05-flujos.md#514-rotación-de-master-key-y-de-kek).

Los CronJobs usan los mismos secretos que el server (`envFrom`), por eso si cambiás el provider tenés que cambiarlo también para ellos.

## Proxies de confianza

Detrás de un balanceador o ingress, el auth-server tiene que saber de quién confiar para leer la IP real del cliente en `X-Forwarded-For`. Se declara con `TRUSTED_PROXIES` (lista separada por comas de IP o CIDR, por ejemplo `10.0.0.0/8`). Sin esto, el rate limit, el bloqueo por IP y la allowlist de IPs de los clientes API ven la IP del proxy. El valor de ejemplo del ConfigMap base es `10.0.0.0/8`: ajustalo a tu red. Para la CSP y el CORS, ver `CORS_ALLOWED_ORIGINS` en [3. Configuración](03-configuracion.md).

## Checklist de producción

- [ ] `NODE_ENV=production`; `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` en https y sin path.
- [ ] Master key en `file` o `db` con KEK en archivo. Nada de `GUARDIAN_ROOT_V<n>` ni `GUARDIAN_KEK_V<n>` por variable.
- [ ] Respaldo de las ROOT y de la KEK, separado de los backups de la base, con la ceremonia registrada.
- [ ] Usuario de base dedicado con mínimo privilegio ([2. Base de datos](02-base-de-datos.md)); `GUARDIAN_DATABASE_URL` por secreto.
- [ ] Redis gestionado (`GUARDIAN_REDIS_URL`) si hay más de un pod.
- [ ] `TRUSTED_PROXIES` ajustado; `CORS_ALLOWED_ORIGINS` con los orígenes reales.
- [ ] Notificaciones reales configuradas (por entorno `NOTIFY_*` o por la API de proveedores). Con proveedor `console` el servidor no debe usarse en producción.
- [ ] `PURGE_ENABLED=false` en los pods y CronJobs activos (así viene en el ConfigMap base).
- [ ] Seed corrido con `guardian-seed` (contraseña por archivo montado, `GUARDIAN_SEED_CONFIRM` igual al slug); contraseña del administrador cambiada y su segundo factor enrolado.
- [ ] Tags de imagen explícitos (nunca `latest`), imágenes verificadas.
- [ ] NetworkPolicy con egress ajustado a la base, Redis y SMTP; PDB y HPA activos.
- [ ] `OTEL_ENABLED` y `OTEL_EXPORTER_OTLP_ENDPOINT` si hay observabilidad ([12. Operación](12-operacion.md)).
- [ ] Backups de PostgreSQL probados con una restauración.
