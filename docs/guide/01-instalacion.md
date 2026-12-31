# 1. Instalación

Este capítulo explica cómo levantar guardian en cada ambiente: local con Docker Compose, contenedores sueltos, Kubernetes (chart de Helm o kustomize `dev`, `qa` y `prod`) y un PaaS. Si no sabés por dónde empezar, andá a [Elegí tu plataforma](#elegí-tu-plataforma). La base de datos tiene su propio capítulo: [2. Base de datos](02-base-de-datos.md). Todas las variables de entorno están en [3. Configuración](03-configuracion.md).

## Mapa de componentes

| Componente      | Imagen                                                              | Puerto  | Estado                                                                       |
| --------------- | ------------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------- |
| `auth-server`   | `ghcr.io/josepanz/guardian-auth-server` (distroless, usuario 65532) | 3000    | Sin estado propio: todo va a PostgreSQL                                      |
| `migrate`       | `ghcr.io/josepanz/guardian-auth-server-migrate`                     | Ninguno | One-shot: corre `prisma migrate deploy`                                      |
| `login-ui`      | `ghcr.io/josepanz/guardian-login-ui` (nginx)                        | 8080    | Estática, hace de proxy hacia el auth-server                                 |
| `admin-console` | `ghcr.io/josepanz/guardian-admin-console` (nginx)                   | 8080    | Estática, proxy same-origin hacia el auth-server                             |
| `standalone`    | `ghcr.io/josepanz/guardian-standalone` (Node, usuario `node`)       | 3000    | Opcional: todo lo anterior en una sola imagen, para free-tier                |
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

## Elegí tu plataforma

guardian es un servidor de larga duración (conexiones a PostgreSQL, SSE del feed de revocaciones, outbox de eventos): se despliega donde corra un contenedor. Todo lo que hay en `deploy/` son ejemplos de la misma imagen en distintos lugares, **ninguno es obligatorio**: `render.yaml` es un ejemplo más.

| Quiero desplegar en...                                           | Usá                                                                                                       | Guía                                                                     |
| ---------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| Mi máquina o un VPS con Docker                                   | Imagen sola (`docker run`) o `deploy/docker/compose.standalone.yaml`                                      | [Una imagen: docker run y compose](#una-imagen-docker-run-y-compose)     |
| Kubernetes: k3s, Rancher, RKE2, EKS, GKE, AKS, kind              | **Chart de Helm** `deploy/helm/guardian` (split o standalone)                                             | [Kubernetes con Helm](#kubernetes-con-helm)                              |
| Kubernetes con GitOps o sin Helm                                 | **kustomize** `deploy/k8s` (base y overlays `dev`, `qa`, `prod`)                                          | [Kubernetes](#kubernetes)                                                |
| Un PaaS de contenedores: Render, Fly.io, Railway, Koyeb, Heroku… | Imagen `guardian-standalone` + Postgres externo                                                           | [Un solo servicio](#despliegue-en-un-solo-servicio-free-tier)            |
| Netlify, Vercel o Cloudflare Pages                               | **No sirven para el servidor.** Solo estáticos: `login-ui` y `admin-console` con el servidor en otro lado | [Estáticos](#estáticos-en-netlify-vercel-o-cloudflare-pages)             |
| AWS Lambda, Cloud Functions, Azure Functions                     | **No recomendado**: procesos largos, SSE, outbox y conexiones persistentes a Postgres                     | [Por qué no serverless](#estáticos-en-netlify-vercel-o-cloudflare-pages) |

```mermaid
flowchart TD
  A["Dónde voy a correr guardian"] --> B{"Tengo un cluster de Kubernetes"}
  B -- "Sí" --> C{"Uso Helm"}
  C -- "Sí" --> H["Chart de Helm: split o standalone"]
  C -- "No" --> K["kustomize: deploy/k8s"]
  B -- "No" --> D{"Tengo un host con Docker"}
  D -- "Sí" --> E["compose.standalone.yaml o docker run"]
  D -- "No" --> F{"Es un PaaS de contenedores"}
  F -- "Sí" --> G["Imagen standalone: Render, Fly, Railway, Koyeb"]
  F -- "No" --> X["Plataforma solo de estáticos o serverless: no sirve para el servidor"]
```

### Requisitos comunes

Valen en cualquier plataforma:

- **PostgreSQL 15 o superior** (el servidor funciona desde la 11; la CI y los ejemplos usan 17), gestionado o propio, con TLS (`sslmode=require`) fuera de tu red privada. Ver [2. Base de datos](02-base-de-datos.md).
- **TLS y dominio delante**: `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` son https y sin barra final. Lo termina el ingress, el balanceador o el PaaS.
- **Master key** (`openssl rand -hex 32`), guardada también fuera de la plataforma: sin ella la base es inservible. Por archivo siempre que se pueda ([Bootstrap de la master key](#bootstrap-de-la-master-key)).
- **`TRUSTED_PROXIES`** con el rango **medido** del proxy que está delante ([3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)). Vacío no es inseguro pero hace que todos los usuarios compartan el límite de intentos de login.
- **Redis si hay más de una réplica** del servidor (`GUARDIAN_REDIS_URL`): rate limit, feed de revocaciones y anti-replay compartidos. El chart de Helm lo exige.
- Correo saliente (`NOTIFY_EMAIL_*`, `SMTP_*`): en producción es obligatorio para verificación y recuperación de contraseña.
- Tags de imagen explícitos, nunca `latest`.

### Camino rápido por plataforma

```mermaid
sequenceDiagram
  participant T as Vos
  participant P as Plataforma
  participant D as PostgreSQL
  participant G as guardian
  T->>P: crea el Secret o las variables: base, master key, correo
  T->>P: instala la imagen con el tag de release
  P->>G: arranca y migra con advisory lock o con un Job
  G->>D: prisma migrate deploy
  G-->>P: /health/ready en 200
  T->>G: GET /.well-known/openid-configuration
  T->>G: entra a la consola con el admin del seed
```

| Plataforma                   | Comando o pasos                                                                                                          |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Docker (un host)             | `cd deploy/docker && docker compose -f compose.standalone.yaml up -d --wait` (antes, `secrets/` y `.env`: ver más abajo) |
| Kubernetes, un solo servicio | `helm install guardian deploy/helm/guardian -f values.yaml` con `topology: standalone`                                   |
| Kubernetes, tres piezas      | `helm install guardian deploy/helm/guardian -f values.yaml` con `topology: split` (migración como Job, HPA opcional)     |
| Kubernetes con kustomize     | `kubectl apply -k deploy/k8s/overlays/prod` ([Kubernetes](#kubernetes))                                                  |
| Render                       | _New → Blueprint_ con `deploy/paas/render.yaml`                                                                          |
| Fly.io                       | `fly launch --no-deploy --copy-config` con `deploy/paas/fly.toml.example`                                                |
| Railway, Koyeb y similares   | Imagen + variables del panel: [`deploy/paas/README.md`](../../deploy/paas/README.md)                                     |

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

### Una imagen: docker run y compose

La imagen `guardian-standalone` corre sola con PostgreSQL externo. Mínimo con `docker run` (la master key como archivo, la base fuera de Docker; reemplazá cada valor de ejemplo):

```bash
openssl rand -hex 32 > guardian_root_v1 && chmod 600 guardian_root_v1   # guardala también fuera de este host
docker run -d --name guardian -p 127.0.0.1:3000:3000 \
  --read-only --tmpfs /tmp:size=64m --cap-drop ALL --memory 512m \
  -e NODE_ENV=production -e HOME=/tmp \
  -e ISSUER_URL=https://guardian.example.com \
  -e LOGIN_UI_URL=https://guardian.example.com \
  -e ADMIN_CONSOLE_URL=https://guardian.example.com \
  -e GUARDIAN_DATABASE_URL='postgresql://guardian:CAMBIAR@db.example.internal:5432/guardian?schema=public&connection_limit=5&sslmode=require' \
  -e MASTER_KEY_PROVIDER=file -e MASTER_KEY_FILES=1:/run/secrets/root_v1 \
  -v "$PWD/guardian_root_v1:/run/secrets/root_v1:ro" \
  -e MIGRATE_ON_START=true \
  -e NOTIFY_SMS_PROVIDERS=none -e NOTIFY_EMAIL_PROVIDERS=smtp \
  -e NOTIFY_EMAIL_FROM=no-reply@example.com -e SMTP_HOST=smtp.example.com \
  -e TRUSTED_PROXIES='<rango del proxy TLS que está delante>' \
  ghcr.io/josepanz/guardian-standalone:1.10.0
curl -fsS http://127.0.0.1:3000/health/ready
```

Con `--read-only`, `HOME=/tmp` y el `tmpfs` en `/tmp` la migración al arrancar tiene dónde escribir el caché de Prisma. Para el primer administrador agregá `SEED_ON_START=true`, `GUARDIAN_SEED_ADMIN_EMAIL`, `GUARDIAN_SEED_CONFIRM=platform` y `GUARDIAN_SEED_ADMIN_PASSWORD_FILE` (archivo montado); apagalo después.

**Compose con PostgreSQL incluido:** [`deploy/docker/compose.standalone.yaml`](../../deploy/docker/compose.standalone.yaml) levanta la imagen y Postgres 17 con límites de memoria, healthchecks, filesystem de solo lectura y la master key y la contraseña del admin como **secretos por archivo**. La contraseña de la base va en `.env` (la URL de conexión se arma con ella).

```bash
cd deploy/docker
mkdir -p secrets && umask 077
openssl rand -hex 32 > secrets/guardian_root_v1
printf '%s' 'una-contrasena-de-12-a-128-caracteres' > secrets/guardian_admin_password
cp compose.standalone.env.example .env      # completá POSTGRES_PASSWORD, la URL pública y el SMTP
docker compose -f compose.standalone.yaml up -d --wait
```

El servicio escucha solo en `127.0.0.1:3000`: poné delante un proxy con TLS (Caddy, nginx, Traefik) y declará su IP en `TRUSTED_PROXIES`. Una sola instancia y sin Redis; para escalar, Kubernetes.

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

## Kubernetes con Helm

El chart `deploy/helm/guardian` despliega guardian en cualquier Kubernetes (k3s, Rancher, RKE2, EKS, GKE, AKS, kind). Referencia de values: [`deploy/helm/guardian/README.md`](../../deploy/helm/guardian/README.md). La versión del chart y su `appVersion` se actualizan solas en cada release estable y **el tag de imagen por defecto es `appVersion`** (nunca `latest`).

| `topology`   | Qué despliega                                                                                                                         | Cuándo                                                    |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `split`      | `auth-server`, `login-ui` y `admin-console` (tres Deployments y tres hosts), CronJobs de purga y de master keys, HPA y PDB opcionales | Producción con varias réplicas y UIs aparte               |
| `standalone` | Un Deployment con la imagen `guardian-standalone` (servidor + las dos UIs en el mismo origen), migración al arrancar                  | Entornos chicos, k3s de una sola máquina, demos y staging |

```mermaid
flowchart LR
  subgraph split
    ing1["Ingress: 3 hosts"] --> a["auth-server"]
    ing1 --> l["login-ui"]
    ing1 --> c["admin-console"]
    l --> a
    c --> a
    job["Job de migración (hook pre-install y pre-upgrade)"] --> pg1[("PostgreSQL")]
    a --> pg1
  end
  subgraph standalone
    ing2["Ingress: 1 host"] --> s["guardian-standalone"]
    s --> pg2[("PostgreSQL")]
  end
```

### Instalación mínima (standalone)

```bash
kubectl create namespace guardian
# Secret con la URL de la base (y la de Redis si usás más de una réplica)
kubectl -n guardian create secret generic guardian-secrets \
  --from-literal=GUARDIAN_DATABASE_URL='postgresql://guardian:CAMBIAR@db.example.internal:5432/guardian?schema=public&connection_limit=5&sslmode=require'
# Master key como archivo (una clave por versión: v1, v2...)
openssl rand -hex 32 | tr -d '\n' | kubectl -n guardian create secret generic guardian-master-keys --from-file=v1=/dev/stdin
cat > values.yaml <<'YAML'
topology: standalone
config:
  issuerUrl: https://guardian.example.com
  loginUiUrl: https://guardian.example.com
  adminConsoleUrl: https://guardian.example.com
  corsAllowedOrigins: [https://app.example.com]
  trustedProxies: 10.42.0.0/16        # el CIDR de pods de tu cluster si el ingress corre como pods (medilo)
  notify: { emailFrom: no-reply@example.com, smtp: { host: smtp.example.com } }
secrets: { existingSecret: guardian-secrets }
masterKey: { existingSecret: guardian-master-keys }
ingress: { enabled: true, className: traefik, annotations: { cert-manager.io/cluster-issuer: letsencrypt } }
YAML
helm install guardian deploy/helm/guardian -n guardian -f values.yaml --wait --timeout 8m
```

Con `topology: split` los tres hosts (`issuerUrl`, `loginUiUrl`, `adminConsoleUrl`) tienen que ser **distintos** (el chart deriva los hosts del ingress de esas URL y falla si se repiten) y la migración corre como **Job hook `pre-install` y `pre-upgrade`**: si falla, el release falla y los pods viejos siguen sirviendo. Las migraciones deben ser compatibles hacia atrás (expand y después contract).

### Secretos y master key

Prioridad de la fuente de secretos: **`secrets.existingSecret` > `secrets.externalSecret` > `secrets.create`**.

| Fuente                         | Uso                                                                                                                                                                                                      |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `existingSecret` (recomendado) | Un Secret que ya existe (sealed-secrets, sops, a mano). Claves: `GUARDIAN_DATABASE_URL` (obligatoria), `GUARDIAN_REDIS_URL`, `SMTP_USER`, `SMTP_PASSWORD` y `GUARDIAN_ROOT_V<n>` si el provider es `env` |
| `externalSecret`               | Crea un `ExternalSecret` (External Secrets Operator) con `secretStoreRef` y `data`; en `split` es un hook con peso `-10` para existir antes del Job de migración                                         |
| `create` (solo pruebas)        | El chart crea el Secret con los valores de `secrets.values` y `secrets.masterKeys`. **Quedan en tus values y en el release de Helm**: `helm install` lo advierte                                         |

`masterKey.provider` es `file` por defecto (un archivo por versión montado en `masterKey.mountPath` desde `masterKey.existingSecret`). `db` agrega la KEK por archivo. `env` **se rechaza** salvo `masterKey.allowEnvInProduction=true`.

### Réplicas, Redis y alta disponibilidad

El chart **falla al renderizar** si el servidor tiene más de una réplica (o `autoscaling.maxReplicas` mayor a 1) sin `redis.enabled=true`; el Secret tiene que traer `GUARDIAN_REDIS_URL`. En `split`, `authServer.autoscaling.enabled=true` crea el HPA (CPU 70 %, memoria 80 %). El PDB (`minAvailable: 1`) solo se crea con más de una réplica, para no bloquear los drains con una sola. Los recursos (`requests` y `limits`) tienen defaults en todos los componentes y el contexto de seguridad es el de kustomize: usuario no root, `readOnlyRootFilesystem`, sin capabilities, seccomp `RuntimeDefault`.

### Ingress, NetworkPolicy y TLS

`ingress.enabled=true` con `ingress.className` (`traefik` en k3s, `nginx`...). Los hosts salen de las URL públicas; `ingress.tls` usa el Secret `<release>-guardian-tls` (lo llena cert-manager si agregás su anotación). El feed SSE de revocaciones necesita sin buffering (`nginx.ingress.kubernetes.io/proxy-buffering: "off"`). `networkPolicy.enabled=true` crea políticas **solo para los pods del release** (entrada desde el namespace del ingress, salida a DNS, Postgres, Redis, SMTP y HTTPS público): ajustá `networkPolicy.ingressNamespace` (`ingress-nginx`, o `kube-system` en k3s con Traefik) y `privateCidrs`.

### Primer arranque, actualización y rollback

```bash
# Primer arranque (opcional): admin inicial. En standalone corre al arrancar, en split como hook post-install.
kubectl -n guardian create secret generic guardian-seed --from-literal=admin-password='una-contrasena-de-12-a-128-caracteres'
helm upgrade guardian deploy/helm/guardian -n guardian -f values.yaml --set seed.enabled=true --set seed.adminEmail=admin@example.com --set seed.existingSecret=guardian-seed
# Después, apagalo: --set seed.enabled=false
helm upgrade guardian deploy/helm/guardian -n guardian -f values.yaml    # nueva versión del chart
helm rollback guardian -n guardian                                       # vuelve al release anterior (el esquema solo avanza)
```

Un rollback de imagen no deshace migraciones: por eso deben ser compatibles hacia atrás. Los Secrets de `create` y los `ExternalSecret` de `split` son hooks y `helm uninstall` **no los borra**.

### k3s, Rancher y RKE2

- **k3s** trae **Traefik** (`ingress.className: traefik`), `local-path` (guardian no usa volúmenes: no lo necesita) y `metrics-server` (necesario para el HPA). El CIDR de pods por defecto es `10.42.0.0/16`; es el candidato para `trustedProxies` si el tráfico llega por el ServiceLB (medilo, ver [3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)).
- **cert-manager** con un `ClusterIssuer` de Let's Encrypt y la anotación `cert-manager.io/cluster-issuer` en `ingress.annotations`. Con Traefik, el HTTP-01 funciona con la clase `traefik` en el solver.
- **Rancher**: instalá el chart desde _Apps → Repositories_ apuntando al repo, o con `helm` contra el cluster importado; los values son los mismos. **RKE2** trae ingress-nginx (`className: nginx`, `ingressNamespace: kube-system`).
- **IP real del cliente**: con `externalTrafficPolicy: Cluster` (el default de los Service `LoadBalancer`) el ingress ve la IP del nodo y no la del cliente. Usá `Local` o PROXY protocol en el balanceador, y declará el rango resultante en `trustedProxies`.

## Estáticos en Netlify, Vercel o Cloudflare Pages

**El servidor no puede correr ahí.** Esas plataformas sirven archivos estáticos y funciones de corta vida; el auth-server necesita un proceso largo con conexiones persistentes a PostgreSQL, el feed SSE de revocaciones, el outbox de webhooks y tareas periódicas. Lo mismo vale para **AWS Lambda, Cloud Functions y Azure Functions**: no se recomiendan (frío de cientos de ms en cada login, conexiones a Postgres que se agotan sin un pooler, SSE y outbox incompatibles con ejecuciones cortas).

Lo que sí es estático son `login-ui` y `admin-console` (las SPAs compiladas). Se pueden servir desde una de esas plataformas **con el auth-server desplegado en otro lado** si se cumple lo que las imágenes de nginx hacen por vos:

| Qué                          | Requisito                                                                                                                                                                                                                                                                              |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Mismo origen para la API** | Las SPAs llaman por rutas relativas (`/oauth2`, `/v1`, `/captcha`, `/.well-known`) y la CSP usa `connect-src 'self'`. La plataforma tiene que **reenviar esas cuatro rutas** al auth-server (regla de proxy con estado 200, no redirección) conservando cookies y el encabezado `Host` |
| **CSP**                      | La CSP la manda la plataforma como cabecera (`_headers` en Netlify y Cloudflare Pages, `vercel.json` en Vercel): la misma de `deploy/docker/nginx/security-headers.conf.template`, con `script-src 'self'`, sin `unsafe-inline` ni `unsafe-eval`                                       |
| **URLs**                     | `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` del auth-server son los hosts estáticos públicos; `ISSUER_URL` es el del auth-server. Los clientes BFF del seed registran esos orígenes                                                                                                           |
| **CORS**                     | Con el proxy same-origin no hace falta CORS para las SPAs de guardian. `CORS_ALLOWED_ORIGINS` sigue siendo para **tus apps** que llaman a la API directamente                                                                                                                          |
| **IP del cliente**           | El auth-server verá la IP del proxy de la plataforma: declarala en `TRUSTED_PROXIES` solo si la mediste ([3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)); si no, vacío y cupos compartidos                                                   |

> **Alcance.** Este repo prueba y publica las imágenes `guardian-login-ui` y `guardian-admin-console` (nginx) y `guardian-standalone`. Servir las SPAs desde una plataforma estática es posible por los requisitos de arriba, pero **no está cubierto por las pruebas del proyecto**: validalo en tu entorno (login completo, cookies, CSP sin violaciones en la consola del navegador) antes de depender de eso. Para un despliegue sin sorpresas, usá las imágenes.

## PostgreSQL y Redis gestionados

- PostgreSQL 11 o superior por el `sha256()` nativo (el compose y la CI usan 17). Elegí topología y usuario según [2. Base de datos](02-base-de-datos.md).
- Para Redis usá `GUARDIAN_REDIS_URL` (`redis://` o `rediss://` con TLS). Si está vacía, no se usa Redis.
- El auth-server necesita conexión directa o un pooler en modo sesión. Detalles de pooler en el capítulo de base de datos.

## Migraciones

En producción, siempre en un paso aparte del arranque (con varias réplicas, el Job). La imagen `standalone` puede migrar sola al arrancar con `MIGRATE_ON_START=true` (apagado por defecto, ver [Despliegue en un solo servicio](#despliegue-en-un-solo-servicio-free-tier)):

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

   | Variable                                                             | Obligatoria       | Efecto                                                                                                                                                                                                                                   |
   | -------------------------------------------------------------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `GUARDIAN_SEED_ADMIN_EMAIL`                                          | sí                | Correo del primer administrador                                                                                                                                                                                                          |
   | `GUARDIAN_SEED_ADMIN_PASSWORD` o `GUARDIAN_SEED_ADMIN_PASSWORD_FILE` | sí                | Contraseña (12 a 128 caracteres). **Sin valor por defecto, ni en desarrollo.** Preferí el archivo montado: no aparece en `env` ni en `ps`                                                                                                |
   | `GUARDIAN_SEED_TENANT_SLUG`, `GUARDIAN_SEED_TENANT_NAME`             | no                | Tenant de plataforma (`platform` y `Platform` por defecto)                                                                                                                                                                               |
   | `GUARDIAN_SEED_ADMIN_NAME`                                           | no                | Nombre visible (`Admin`)                                                                                                                                                                                                                 |
   | `GUARDIAN_SEED_FILE` o `--file <seed.json>`                          | no                | JSON `{ "tenant": {...}, "admin": { "email", "displayName", "passwordFile" }, "captchaSites": [...], "resources": [...], "legalDocuments": [...], "federationSources": [...], "oauthClients": [...] }`; las variables tienen precedencia |
   | `GUARDIAN_SEED_FILE_OPTIONAL`                                        | no                | `true`: si el archivo de `GUARDIAN_SEED_FILE` no existe, se sigue solo con las variables (el Job de k8s lo usa porque la clave `seed.json` del Secret es opcional). Un archivo presente e inválido sigue fallando                        |
   | `GUARDIAN_SEED_SECRETS_OUT` o `--secrets-out <archivo>`              | si hay altas      | Archivo (0600) donde van la sitekey y la secreta de los sitios de captcha **nuevos**; ver "Sitios de captcha declarativos"                                                                                                               |
   | `GUARDIAN_SEED_CONFIRM` o `--confirm <slug>`                         | **en producción** | Debe ser **exactamente** el slug del tenant: evita sembrar una base equivocada                                                                                                                                                           |
   | `GUARDIAN_SEED_TX_TIMEOUT_MS`, `GUARDIAN_SEED_TX_MAX_WAIT_MS`        | no                | Milisegundos (1 a 600000) que puede durar la transacción del seed y que puede esperar una conexión (10000 y 5000 por defecto). Subilos si falla con `P2028` contra una base lejana; no cambian los plazos del servidor                   |
   | `GUARDIAN_SEED_DRY_RUN` o `--dry-run`                                | no                | `true`: simulación, no escribe nada. La bandera **o** la variable lo activan (la variable no apaga la bandera); un valor que no sea `true`/`false` termina con exit 2 sin tocar la base                                                  |

   Además necesita la configuración normal del server (`GUARDIAN_DATABASE_URL`, la master key y las URL, que se validan igual). `--dry-run` (o `GUARDIAN_SEED_DRY_RUN=true`) muestra qué haría sin escribir. La contraseña no se acepta por argumento de línea de comandos.

   **Modo sin ambigüedad.** La primera línea de la salida dice el modo (`"msg":"Seed: modo dry-run (no escribe nada)","dryRun":true` o `"msg":"Seed: modo aplicar (escribe en la base)","dryRun":false`) y la última lo confirma: `"msg":"Seed (dry-run): nada se escribió"` o `"msg":"Seed aplicado"`. Si la primera línea no dice `dryRun:true`, **cortalo**: va a escribir.

   **En un PaaS sin shell** (Render, Railway, Fly, Cloud Run jobs...) corré la simulación con la variable, que no depende de cómo la plataforma arma los argumentos: `GUARDIAN_SEED_DRY_RUN=true` en el job one-shot y el comando `node dist/cli/seed.js`; cuando la salida te convenza, borrá la variable (o ponela en `false`) y volvé a correrlo. Con Docker es lo mismo: `docker run ... --entrypoint /nodejs/bin/node <imagen> dist/cli/seed.js --dry-run` o `docker run ... -e GUARDIAN_SEED_DRY_RUN=true ...`.

   > **Trampa de `node -e`.** No lo simules con `node -e 'process.argv.push("--dry-run"); require("/app/dist/cli/seed.js")'`: con `-e` no hay script, `process.argv` queda `[node, "--dry-run"]` y la CLI lee los argumentos desde la posición 2. Hasta 1.15 eso **aplicaba de verdad**; desde 1.16.0 la CLI detecta ese caso y lo trata como dry-run, pero la forma correcta es la bandera tras el script (`node dist/cli/seed.js --dry-run`) o la variable.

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
   - **Resguardo del login propio (desde 1.16.0):** un sitio con `login`, `register` o `reset` en `enforcedActions` lo usa la login-ui de guardian, así que su `allowedHosts` debe admitir el host de `LOGIN_UI_URL` y `widget.providerRender` no puede ser `host`. Si no, **exit 2 sin escribir nada** (`captchaSites[0].config: enforcedActions.loginUiHostNotAllowed` / `enforcedActions.providerRenderHost`). Se valida el estado **declarado**, aunque el sitio ya exista y no cambie: si tu `seed.json` heredó un sitio así, corregilo antes de actualizar (con `SEED_ON_START=true` el arranque fallaría). Detalle en [4b, 8](04b-api-administracion.md#8-sitios-de-captcha).
   - **`--dry-run`** (o `GUARDIAN_SEED_DRY_RUN=true`): lee la base y muestra `created` / `updated` / `unchanged` por sitio sin escribir ni emitir secretas. La salida son solo estados y conteos.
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

   **Login con Google y con Apple declarativo (`federationSources`, oleada 19c).** El `seed.json` puede declarar las fuentes de Google y Apple. **El archivo no lleva secretos**: el secreto de cliente de Google o la clave `.p8` de Apple se leen de una variable de entorno (`secretEnv`) o de un archivo montado (`secretFile`, preferible: un Secret).

   ```json
   {
     "federationSources": [
       {
         "preset": "google",
         "config": {
           "clientId": "123456-abc.apps.googleusercontent.com",
           "allowedHostedDomains": ["example.com"]
         },
         "secretEnv": "GOOGLE_OIDC_CLIENT_SECRET"
       },
       {
         "preset": "apple",
         "name": "Apple",
         "enabled": true,
         "config": {
           "teamId": "TEAM123456",
           "keyId": "KEY1234567",
           "clientId": "com.example.web",
           "audiences": ["com.example.app"]
         },
         "secretFile": "/run/secrets/apple-authkey.p8"
       }
     ]
   }
   ```

   **Documentos legales (`legalDocuments`, oleada 19d).** Opcional: `"legalDocuments": [ { "type": "terms", "required": true, "content": { "es": { "url": "https://example.com/terminos" } } } ]` (tipos `terms` y `privacy`; `content` con `url` https y/o `text` por idioma `es`/`en`/`pt`). Crea la **versión 1** de un tipo solo si el tenant de plataforma nunca tuvo un documento de ese tipo (idempotente; un cambio de texto se publica por la API, con MFA y auditoría, y nunca fuerza una reaceptación desde el seed). Un valor inválido termina con exit 2 sin escribir nada. La salida suma `legalDocuments: { documentsCreated }`. Ver [4b.23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d).

   Es **idempotente y solo crea**: una fuente del mismo nombre (incluso con borrado lógico) no se toca ni se rota, y **si el secreto no está disponible la fuente se omite** y su nombre sale en `federationSources.skipped` (así un `seed.json` de ejemplo corre sin proveedores). La validación es la de la API de administración ([04b, 6.0](04b-api-administracion.md#60-plantillas-google-y-apple-sign-in-with-apple)); un error termina con **exit 2 sin escribir nada** (mensajes con posición y campo, nunca valores, p. ej. `federationSources[1].config.teamId`). El seed necesita la master key (cifra el secreto con GEE-1). Recordá agregar los hosts del proveedor a `OUTBOUND_ALLOWED_HOSTS` ([12.9](12-operacion.md)). La salida suma `federationSources: { created, unchanged, skipped }`.

   **Clientes OAuth de ejemplo (`oauthClients`, oleada 20f).** El `seed.json` puede sembrar los cuatro clientes que casi toda integración necesita, con los dominios de ejemplo que reemplazás por los tuyos. Cada entrada lleva un `kind` cerrado y se valida con **las mismas reglas que la API de administración** ([4b](04b-api-administracion.md)): redirects exactas sin comodines, `https` en producción, RFC 8252 para nativos, grants permitidos.

   | `kind`   | Qué crea                                                                                                           | Campos propios                                                                     |
   | -------- | ------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------- |
   | `web`    | Confidencial (`client_secret_basic`), `authorization_code` + PKCE + `refresh_token`                                | `redirectUris` (obligatorio), `postLogoutRedirectUris`, `secretEnv` o `secretFile` |
   | `spa`    | Público con PKCE y `refresh_token`                                                                                 | `redirectUris` y `allowedOrigins` (CORS), obligatorios                             |
   | `native` | Público, `applicationType: native`, **propio de confianza** (omite el consentimiento con esquema propio, RFC 8252) | `redirectUris`, p. ej. `com.example.app:/callback`                                 |
   | `m2m`    | Confidencial con `client_credentials`; los tokens llevan los permisos que se asignan                               | `permissions` (`{ "<recurso>": ["orders:read"] }`), `secretEnv` o `secretFile`     |

   ```json
   {
     "resources": [
       {
         "identifier": "https://api.example.com",
         "name": "API de ejemplo",
         "permissions": ["orders:read", "orders:write"]
       }
     ],
     "oauthClients": [
       {
         "kind": "web",
         "clientId": "example-web",
         "name": "Web confidencial",
         "redirectUris": ["https://app.example.com/callback"],
         "postLogoutRedirectUris": ["https://app.example.com/"],
         "secretEnv": "EXAMPLE_WEB_SECRET"
       },
       {
         "kind": "spa",
         "clientId": "example-spa",
         "redirectUris": ["https://spa.example.com/callback"],
         "allowedOrigins": ["https://spa.example.com"]
       },
       {
         "kind": "native",
         "clientId": "example-native",
         "redirectUris": ["com.example.app:/callback"]
       },
       {
         "kind": "m2m",
         "clientId": "example-service",
         "permissions": { "https://api.example.com": ["orders:read"] },
         "secretFile": "/run/secrets/example-service-secret"
       }
     ]
   }
   ```

   **El archivo no lleva secretos.** Los clientes `web` y `m2m` leen el secreto de una variable (`secretEnv`) o de un archivo montado (`secretFile`, preferible). Tiene que tener el formato de guardian, `gcs1_` más 43 caracteres base64url (32 bytes aleatorios); generalo una sola vez y guardalo en tu gestor de secretos: `node -e "console.log('gcs1_' + require('crypto').randomBytes(32).toString('base64url'))"`. Un valor con otro formato termina con **exit 2** (el mensaje nombra el campo, nunca el valor). Si la variable o el archivo no existen, el cliente se **omite** y su `clientId` sale en `oauthClients.skipped` (así un `seed.json` de ejemplo corre sin secretos). Los clientes públicos (`spa`, `native`) no admiten secreto.

   **Idempotente y solo crea.** Un cliente con el mismo `clientId` (incluso con borrado lógico) no se toca, y **los permisos de un `m2m` existente tampoco se amplían**: para cambiarlos usá la consola (pantalla del recurso). `clientId` es una clave estable propia (`^[a-z][a-z0-9_-]{2,62}$`, sin repetir ni usar `guardian-console`/`guardian-account`). **Scopes del `m2m`.** `client_credentials` solo concede un scope que el cliente tenga registrado. Si el `m2m` del seed no declara `scopes`, el seed le registra como scopes las **claves de los permisos** que se le asignan (`["orders:read"]` en el ejemplo), así `POST /oauth2/token` con `grant_type=client_credentials` funciona de entrada (sin `scope` usa todos; con `scope=orders:read` pide uno). Los permisos efectivos del token siguen saliendo de la asignación por recurso, no del scope. Si declarás `scopes`, se respetan tal cual. **Qué hace (y qué no) el seed como tenant.** `guardian-seed` crea EL tenant de plataforma: el rol `admin` de ese tenant recibe también los permisos de plataforma (claves de firma, master keys, mantenimiento, ajustes globales). Es por diseño: no lo uses para sembrar tenants de clientes (un `GUARDIAN_SEED_TENANT_SLUG` distinto convertiría a su administrador en administrador de plataforma); los demás tenants se crean por la API de administración (`POST /v1/admin/tenants`, con doble control si está activo) y su primer administrador es quien los crea. Un administrador de plataforma opera sobre su propio tenant: un pedido de maker-checker de otro tenant responde 404 aunque tenga permisos de plataforma, salvo que sea miembro de ese tenant (el aislamiento entre tenants no tiene excepciones por rol). Los permisos de un `m2m` tienen que ser de recursos declarados en `resources` del mismo archivo y de su catálogo; el seed los aplica después de crear los recursos y suma la audiencia del recurso al cliente. El seed necesita la master key (hashea el secreto con la versión activa) y la salida suma `oauthClients: { created, unchanged, permissionsGranted, skipped }`. En Kubernetes, los secretos van como claves del Secret `guardian-seed` y se montan en `/run/secrets/seed/<clave>` ([`secret.example.yaml`](../../deploy/k8s/components/seed/secret.example.yaml)). Registro completo del cliente nativo: [10.9](10-modos-de-integracion.md#109-apps-flutter-ios-y-android).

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

Detrás de un balanceador o ingress, el auth-server tiene que saber de quién confiar para leer la IP real del cliente en `X-Forwarded-For`. Se declara con `TRUSTED_PROXIES` (lista separada por comas de IP o CIDR, por ejemplo `10.0.0.0/8`). Sin esto, el rate limit, el bloqueo por IP y la allowlist de IPs de los clientes API ven la IP del proxy. El valor de ejemplo del ConfigMap base es `10.0.0.0/8`: ajustalo a tu red. Para la CSP y el CORS, ver `CORS_ALLOWED_ORIGINS` en [3. Configuración](03-configuracion.md). **Cómo obtener los rangos en Render, Fly.io, Railway, Heroku, Cloud Run, Azure App Service, AWS (ALB) y Cloudflare**, y qué hacer cuando el proveedor no los publica: [3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos).

## Despliegue en un solo servicio (free-tier)

Para un entorno chico (demo, staging, un producto que recién empieza) cuatro imágenes y un Ingress son demasiado. La imagen **`guardian-standalone`** corre en **un único servicio web**: un proceso, un puerto, ~512 MB de RAM, sin volumen. El `auth-server` sirve también `login-ui` y `admin-console` ya compiladas, en el **mismo origen** (el patrón BFF de siempre: cookies HttpOnly y CSRF same-site, sin proxy). PostgreSQL es externo y gestionado; Redis, opcional. Es **opt-in**: el despliegue de cuatro imágenes y Kubernetes no cambia en nada.

```mermaid
flowchart LR
  user["Navegador"] --> paas["PaaS: TLS y dominio"]
  app["Tu aplicación o API"] --> paas
  paas --> svc["guardian-standalone: auth-server, login-ui y admin-console"]
  svc --> pg[("PostgreSQL gestionado: Supabase, Neon...")]
  svc -.->|"opcional"| redis[("Redis externo")]
  svc -.-> mail["SMTP del proveedor"]
```

### Cómo sirve las pantallas

Con `SERVE_UI=true` el servidor responde, antes que la API y solo con `GET` y `HEAD`:

| Ruta                                                                                                                                                  | Qué devuelve                                                                    |
| ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `/login`, `/consent`, `/notice`, `/error`, `/logout`, `/reset`, `/register`, `/verify-email`, `/mfa`, `/mfa/enroll`, `/stepup`, `/device`, `/account` | `index.html` de **login-ui** (la tabla de rutas de la UI)                       |
| `/assets/*`                                                                                                                                           | Archivos con hash de Vite: `Cache-Control: public, max-age=31536000, immutable` |
| `/theme/custom.css`, `/theme/config.json`                                                                                                             | Tema (el `config.json` lo genera el servidor con `GUARDIAN_CSP_STYLE_ORIGINS`)  |
| `/` y cualquier otra ruta sin extensión                                                                                                               | `index.html` de **admin-console** (resuelve su propio «no encontrado»)          |
| `/oauth2`, `/userinfo`, `/v1`, `/captcha/v1`, `/health`, `/.well-known`                                                                               | **Nunca** las toma la UI: siguen siendo la API, con su 404 JSON si no existen   |

Los `index.html` van con `Cache-Control: no-cache` y `ETag`; los textos se comprimen en gzip. La postura de seguridad es la de las imágenes nginx: **CSP como cabecera**, sin `unsafe-inline` ni `unsafe-eval` (`script-src 'self'`), con las mismas listas `GUARDIAN_CSP_{FONT,STYLE,IMG}_ORIGINS`; `frame-src 'self'` en login-ui (widget del captcha) y `'none'` en admin-console; más `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, COOP `same-origin`, COEP `credentialless` (aísla el contexto sin romper imágenes ni fuentes de los orígenes permitidos por la CSP), `Permissions-Policy` y `frame-ancestors 'none'`. La búsqueda de archivos es exacta sobre un mapa en memoria (no hay forma de salir del directorio) y las respuestas de la API conservan su `Cache-Control: no-store`.

### Variables mínimas

| Variable                                                                                                 | Valor                                                                                                                                                          |
| -------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `NODE_ENV`                                                                                               | `production`                                                                                                                                                   |
| `ISSUER_URL`, `LOGIN_UI_URL`, `ADMIN_CONSOLE_URL`                                                        | **La misma** URL https del servicio, sin barra final (un solo origen; si difieren, el arranque avisa)                                                          |
| `GUARDIAN_DATABASE_URL`                                                                                  | Postgres externo con `sslmode=require` y `connection_limit=5`                                                                                                  |
| `MIGRATE_DATABASE_URL`                                                                                   | Conexión **directa o en modo sesión**, solo si la anterior pasa por un pooler de transacción (`migrate deploy` no funciona ahí)                                |
| `GUARDIAN_ROOT_V1`                                                                                       | `openssl rand -hex 32`. **Guardala fuera de la plataforma**: sin ella la base es inservible                                                                    |
| `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`                                                                     | `true`: los PaaS no tienen secretos como archivo, así que se acepta la clave por variable de entorno de forma explícita (warning)                              |
| `MIGRATE_ON_START`                                                                                       | `true` (migra con advisory lock antes de escuchar)                                                                                                             |
| `SEED_ON_START`, `GUARDIAN_SEED_ADMIN_EMAIL`, `GUARDIAN_SEED_ADMIN_PASSWORD`, `GUARDIAN_SEED_CONFIRM`    | Primer arranque: crea el tenant `platform` y el admin; `GUARDIAN_SEED_CONFIRM` = slug del tenant. Después, `SEED_ON_START=false`                               |
| `NOTIFY_SMS_PROVIDERS`                                                                                   | `none` si la app no usa SMS: apaga el canal a propósito y el arranque no pide proveedor (ver 3.9). Sin esto, en producción **no arranca**                      |
| `NOTIFY_EMAIL_PROVIDERS`, `NOTIFY_EMAIL_FROM`, `SMTP_HOST` (y `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`) | Obligatorio un proveedor de email (verificación y recuperación de contraseña); el email no admite `none`. El transporte SMTP se abre al enviar, no al arrancar |
| `TRUSTED_PROXIES`, `CORS_ALLOWED_ORIGINS`                                                                | Ver «Límites»                                                                                                                                                  |

`PORT` lo inyecta la plataforma y el servidor ya lo lee (`HOST` por defecto `0.0.0.0`). Todas las variables nuevas están en [3. Configuración, sección 3.19](03-configuracion.md#319-un-solo-servicio-imagen-standalone).

### Memoria (~512 MB)

- La imagen fija `NODE_OPTIONS=--max-old-space-size=320`: el heap de V8 queda en 320 MB y el resto de los 512 es para el motor de Prisma, buffers y la pila. Se ajusta con la variable `NODE_OPTIONS` del servicio.
- **Pool de Prisma chico**: `connection_limit=5` en la URL de la base (por defecto Prisma usa `CPUs x 2 + 1`). Los planes gratuitos de Postgres gestionado limitan las conexiones (a veces a decenas): una instancia no debería pasar de 5 a 10.
- El arranque con `MIGRATE_ON_START` lanza la CLI de Prisma como proceso hijo durante unos segundos: es el pico de memoria; después se libera.

### Sin Redis: qué se pierde

Todo funciona sin `GUARDIAN_REDIS_URL` (los e2e corren así). Con **una sola instancia** (lo que corresponde a este despliegue) la diferencia es solo que ese estado vive en memoria y **se reinicia con cada arranque** (cold start incluido):

| Función                                                                                 | Sin Redis                                                                                                                |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| Rate limit general y de formularios (throttler)                                         | Contadores en memoria por instancia; se reinician al arrancar                                                            |
| Rate limit por API Client, por sitio de captcha y contadores de la escalada por volumen | Ídem (ventanas de 60 s: el impacto de un reinicio es mínimo)                                                             |
| Anti-replay de nonces GRS-1                                                             | Memoria por instancia: con dos instancias un nonce podría repetirse en la otra                                           |
| Feed de revocaciones en vivo (SSE) entre réplicas                                       | No se difunde a otras instancias; los validadores que leen con `?since=` se ponen al día igual (el feed está en la base) |
| Escalera de riesgo del captcha (fallos recientes)                                       | Cae a la tabla `captcha_failure` de la base, compartida                                                                  |
| Caché de configuración                                                                  | Por instancia; otra réplica vería el valor viejo hasta que vence el TTL corto de la caché                                |

Con dos o más instancias, agregá Redis (hay planes gratuitos en proveedores gestionados) con `GUARDIAN_REDIS_URL=rediss://...`.

### Migraciones y seed al arrancar

`MIGRATE_ON_START=true` corre `prisma migrate deploy` **antes de escuchar** dentro de un **advisory lock** de PostgreSQL (`pg_advisory_xact_lock` en una transacción interactiva): si dos instancias arrancan a la vez, la segunda espera a la primera y encuentra el trabajo hecho. Si migrar falla, el proceso sale con error (falla cerrado) y la plataforma lo reinicia. El proceso hijo de Prisma recibe solo la URL de la base y las variables de red (nunca las master keys). `MIGRATE_TIMEOUT_SECONDS` (300) acota la espera.

`SEED_ON_START=true` corre después, dentro del mismo lock, el seed idempotente (`guardian-seed`, ver «Primer arranque»): exige `GUARDIAN_SEED_ADMIN_EMAIL` y la contraseña, y con `GUARDIAN_SEED_FILE` + `GUARDIAN_SEED_FILE_OPTIONAL=true` tolera que el archivo no exista. Es apto para el primer arranque; apagalo después.

> **Producción con varias réplicas:** conviene el Job de migración aparte (imagen `migrate`). Migrar en el arranque hace que un fallo de migración tumbe todas las réplicas y alarga el arranque.

### Probarlo en local

```bash
docker compose --profile standalone up -d --build --wait
curl -fsS http://localhost:3000/.well-known/openid-configuration
# Login:  http://localhost:3000/login      Consola:  http://localhost:3000/
```

El perfil `standalone` levanta PostgreSQL y la imagen con 512 MB, sin Redis y con `MIGRATE_ON_START=true`.

### Paso a paso: Render + Supabase

1. **Base**: en Supabase creá un proyecto. En _Connect_ copiá dos cadenas: el **pooler de transacción** (puerto 6543) para la app y una **conexión directa o pooler en modo sesión** (puerto 5432) para migrar (si Render no tiene IPv6 hacia la base, usá el pooler en modo sesión, que sí es IPv4). Agregá `sslmode=require`.
2. **Servicio**: en Render, _New → Blueprint_ con [`deploy/paas/render.yaml`](../../deploy/paas/render.yaml) (o _Web Service → Existing image_ con `ghcr.io/josepanz/guardian-standalone:<versión>`). El blueprint ya trae la imagen y la versión del release (se actualizan solas); si lo usás, solo cargá las variables `sync: false` del panel, incluida `TRUSTED_PROXIES` medida.
3. **Variables**: `GUARDIAN_DATABASE_URL` = cadena de 6543 + `&connection_limit=5&pgbouncer=true`; `MIGRATE_DATABASE_URL` = cadena de 5432; `GUARDIAN_ROOT_V1` = `openssl rand -hex 32`; el correo y la contraseña del admin. Las tres URL del servicio quedan en `https://guardian.example.com` hasta que Render te dé el dominio real.
4. **Dominio**: cuando Render asigne `https://<servicio>.onrender.com` (o conectes el tuyo), poné esa URL en `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL` y redesplegá.
5. **Verificá**: `curl https://<tu-dominio>/health/ready` y `/.well-known/openid-configuration`; entrá a `https://<tu-dominio>/` con el admin del seed. Después poné `SEED_ON_START=false`.

### Paso a paso: Fly.io + Neon

1. **Base**: en Neon creá un proyecto y copiá la cadena (`sslmode=require`). Neon ofrece host directo y host `-pooler` (pgbouncer): la app puede usar el pooler con `&pgbouncer=true`, y `MIGRATE_DATABASE_URL` el directo.
2. **App**: copiá [`deploy/paas/fly.toml.example`](../../deploy/paas/fly.toml.example) a `fly.toml`, cambiá `app`, la imagen y los dominios, y corré `fly launch --no-deploy --copy-config`.
3. **Secretos**: `fly secrets set GUARDIAN_DATABASE_URL=... MIGRATE_DATABASE_URL=... GUARDIAN_ROOT_V1="$(openssl rand -hex 32)" GUARDIAN_SEED_ADMIN_EMAIL=... GUARDIAN_SEED_ADMIN_PASSWORD=...`.
4. `fly deploy`. La máquina es de 512 MB, `auto_stop_machines` la apaga sin tráfico (cold start). Railway y Koyeb: ver [`deploy/paas/README.md`](../../deploy/paas/README.md).

### Límites

- **Cold start**: los planes gratuitos suelen dormir el servicio sin tráfico; la primera request tarda decenas de segundos (arranque de Node, migración idempotente y conexión a la base). Los tokens y las sesiones viven en la base, así que no se pierden. Para integraciones con tiempos de espera cortos, mantené el servicio despierto con un chequeo externo a `/health/live` o usá un plan sin suspensión.
- **Una sola instancia y sin Redis**: ver la tabla de arriba. No escales a varias réplicas sin Redis.
- **`TRUSTED_PROXIES`**: la plataforma pone su proxy delante. Sin `TRUSTED_PROXIES` el servidor ve la IP del proxy y los límites y bloqueos por IP (login y captcha) comparten un único cupo para todos los usuarios. Fijalo con el rango de proxies que documente tu plataforma (cómo obtenerlo por proveedor: [3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)); si no podés, subí `LOGIN_IP_MAX_FAILED_ATTEMPTS` y `THROTTLE_LIMIT` para que ese cupo compartido no bloquee a todos (el bloqueo por cuenta sigue vigente). No pongas `0.0.0.0/0`: permitiría falsificar `X-Forwarded-For`.
- **Master key por variable de entorno**: es el compromiso de los PaaS sin secretos como archivo. Guardá una copia en un gestor de secretos y planeá pasar a `MASTER_KEY_PROVIDER=db` con KEK por archivo cuando el entorno lo permita ([Bootstrap de la master key](#bootstrap-de-la-master-key)).
- **Correo**: sin un proveedor configurado (`NOTIFY_EMAIL_PROVIDERS`) no salen los correos de verificación ni de recuperación; muchos PaaS gratuitos bloquean el puerto 25 saliente, usá un SMTP/API por 587 o HTTPS.
- **Tema**: sin volúmenes, el `custom.css` de la imagen es el vacío por defecto; para personalizar usá el branding por API (capítulo 7) o construí una imagen derivada.

### Pasar después al despliegue de cuatro imágenes o Kubernetes

No hay migración de datos: **la base y la master key son las mismas**. Las imágenes `auth-server`, `login-ui` y `admin-console` hablan con el mismo esquema (la imagen standalone ejecuta el mismo `migrate deploy` y el mismo código del servidor).

1. Apuntá `GUARDIAN_DATABASE_URL` y `GUARDIAN_ROOT_V<n>` del nuevo despliegue a la misma base y la misma clave.
2. Corré el Job `migrate` (o dejá que ya esté al día) y desplegá `auth-server` + `login-ui` + `admin-console` según [Kubernetes](#kubernetes). Si las URL públicas cambian (por ejemplo `auth.example.com`, `login.example.com`), actualizá `ISSUER_URL`, `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL`, y volvé a correr el seed para que los clientes BFF de las UIs registren los nuevos orígenes (es idempotente). **Cambiar `ISSUER_URL` invalida los tokens ya emitidos** (el `iss` cambia): si querés evitarlo, mantené el mismo dominio para el issuer.
3. Agregá Redis (`GUARDIAN_REDIS_URL`) antes de pasar a más de una réplica y apagá `SERVE_UI`, `MIGRATE_ON_START` y `SEED_ON_START` (en las imágenes separadas ya vienen apagadas).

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
