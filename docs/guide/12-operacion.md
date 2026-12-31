# 12. Operación

Este capítulo reúne lo que hace falta para operar el `auth-server` día a día: monitoreo, rotaciones, auditoría, retención, backups y diagnóstico. Complementa a [OPERATIONS.md](../OPERATIONS.md) (runbook con ceremonia y "key filtrada") y a [SECURITY-MODEL.md](../SECURITY-MODEL.md). La instalación está en [01-instalacion](01-instalacion.md); las variables, en [03-configuracion](03-configuracion.md); los endpoints, en [04b-api-administracion](04b-api-administracion.md).

## 12.1 Qué guarda estado

| Pieza                               | Contiene                                                                                              | Si se pierde                                         |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| PostgreSQL                          | Todo lo persistente (tenants, usuarios, hashes de credenciales, claves de firma envueltas, auditoría) | Restaurar del backup. Sin base no hay servicio       |
| Master key (ROOT)                   | Raíz de derivación y de los envoltorios GKB-1/GEE-1                                                   | Irrecuperable sin custodia: la base queda inservible |
| KEK (solo `MASTER_KEY_PROVIDER=db`) | Clave que cifra las ROOT guardadas en la base                                                         | Sin ella no se abren las ROOT de la base             |
| Redis (opcional)                    | Rate limit compartido, feed de revocaciones, contadores de captcha                                    | Sin estado crítico: degrada a memoria por pod        |

## 12.2 Monitoreo

### Health checks

Son públicos, no pasan por el rate limit y no devuelven detalles internos.

| Endpoint            | Qué comprueba                                                               | Respuesta                                |
| ------------------- | --------------------------------------------------------------------------- | ---------------------------------------- |
| `GET /health/live`  | Que el proceso responde (no toca dependencias)                              | `200 {"status":"ok"}`                    |
| `GET /health/ready` | Base (`SELECT 1`), clave de firma activa y Redis (solo si está configurado) | `200` o `503`, `Cache-Control: no-store` |

```json
{ "status": "ok", "checks": { "database": "up", "signingKey": "up", "redis": "memory" } }
```

`redis` vale `up`, `down` o `memory` (sin `GUARDIAN_REDIS_URL`: el server usa memoria por pod). `ready` es falso si `database` o `signingKey` están `down`, o si `redis` está `down`. Usá `live` para el `livenessProbe` y `ready` para el `readinessProbe` y para los chequeos de despliegue.

### Logs

- Salen en JSON por stdout, sin PII ni secretos. `LOG_LEVEL` admite `debug`, `info`, `warn` y `error` (por defecto `info`).
- El `traceId` que recibe el cliente en un error correlaciona con el log del server y con los eventos de auditoría (`GET /v1/admin/tenants/:tenantId/audit?traceId=...`).
- En el arranque se emiten warnings que conviene revisar tras cada despliegue: variables legadas (`DATABASE_URL`, `REDIS_URL`) en uso, `Redis no configurado: se usa memoria por pod`, `GUARDIAN_MASTER_KEY_BOOTSTRAP=true` (apagar tras el primer arranque) y modos `open`/`shadow` elegidos explícitamente.
- Los servicios que usan las librerías de guardian pueden emitir eventos `shadow` (una línea JSON con `check`, `result`, `reason`, `route`, `clientId`) mientras migran de `off` a `enforce`: ver [10.7](10-modos-de-integracion.md#107-migración-progresiva-off--shadow--enforce). Alertá sobre las denegaciones nuevas, no sobre los allow.
- Reglas de email en los flujos propios ([4b, 21.1](04b-api-administracion.md#211-reglas-de-email-en-los-flujos-propios-de-guardian-por-tenant)): un ruleset configurado que no existe (o falla al evaluar) deja un log de **error** `Error de configuración: el ruleset "<code>" del flujo <flujo> no existe (tenant <id>, modo <modo>)` y el evento de auditoría `EMAIL_RULES_FLOW_CONFIG_ERROR`; en `enforce` el alta se rechaza (fallo cerrado), así que conviene alertar sobre esa línea. Los logs y la auditoría nunca llevan el email: solo `emailHash` (HMAC con clave, 16 hex).
- La línea `Master keys cargadas: v1=verify-only(kcv ..) v2=active(kcv ..)` muestra versión, estado y KCV de cada ROOT: compararla con el acta de la ceremonia.

### OpenTelemetry

Con `OTEL_ENABLED=true` (obligatorio también `OTEL_EXPORTER_OTLP_ENDPOINT`, si no el arranque falla) el server exporta trazas OTLP por HTTP. `OTEL_SERVICE_NAME` (por defecto `guardian-auth-server`) identifica el servicio.

**Métricas.** El mismo SDK exporta métricas por OTLP al mismo colector (`<endpoint>/v1/metrics`) sin configurar nada más; se ajustan con las variables estándar de OpenTelemetry: `OTEL_METRICS_EXPORTER=none` las apaga, `prometheus` expone un scrape en el puerto `OTEL_EXPORTER_PROMETHEUS_PORT` (9464 por defecto) y `console` las imprime. Con `OTEL_ENABLED=false` los instrumentos son no-op (costo cero). Hoy las emite el despachador de webhooks (siguiente sección); las métricas horarias del captcha viven en la base y se leen por la API de administración.

### Eventos de negocio (webhooks)

El despachador corre en cada réplica (`WEBHOOKS_DISPATCH_ENABLED`, `WEBHOOKS_DISPATCH_INTERVAL_MS`, `WEBHOOKS_DISPATCH_BATCH`). Emite **métricas OpenTelemetry** (con `OTEL_ENABLED=true`, ver arriba) y además la señal queda en la tabla `webhook_delivery`, que se consulta con SQL de solo lectura (o desde el historial del panel, [14.7](14-eventos-webhooks.md)).

| Métrica                               | Tipo             | Etiquetas                                                           | Qué mide                                                                                  |
| ------------------------------------- | ---------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `guardian.webhook.deliveries`         | contador         | `outcome` (`delivered`, `retried`, `failed`, `discarded`), `reason` | Cada resultado de una entrega: entregada, reprogramada (reintento), fallida o descartada. |
| `guardian.webhook.attempts`           | contador         | `result` (`success`, `http_4xx`, `http_5xx`, `error`)               | Intentos HTTP contra tus receptores (`error` = sin respuesta: red, timeout, host).        |
| `guardian.webhook.attempt.duration`   | histograma (ms)  | `result`                                                            | Latencia de cada intento HTTP.                                                            |
| `guardian.webhook.pending`            | gauge            | —                                                                   | Entregas `pending` en el outbox (solo réplicas con `WEBHOOKS_DISPATCH_ENABLED=true`).     |
| `guardian.webhook.oldest_pending_age` | gauge (segundos) | —                                                                   | Atraso de la entrega vencida más vieja; 0 si no hay. Debería ser de segundos.             |

`reason` sale de un conjunto cerrado (`none`, `timeout`, `network`, `circuit_open`, `retries_exhausted`, `endpoint_deleted`, `endpoint_inactive`, `event_unknown`, `tenant_gone`, `unexpected`, `http_4xx`, `http_5xx`, `other`): **nunca** lleva el endpoint, el tenant ni la URL (cardinalidad acotada y sin datos de tus receptores). Los gauges consultan la base cada intervalo de exportación y solo se registran en las réplicas que despachan, para no contarlos N veces; en un despliegue con despacho dedicado tomá el valor de **cualquiera** de esas réplicas (no los sumes). Alertas sugeridas: `increase(guardian.webhook.deliveries{outcome="failed"}) > 0`, `guardian.webhook.oldest_pending_age > 900` y `rate(guardian.webhook.attempts{result="error"})` sostenido. Una métrica que falla nunca tumba una entrega. Consultas SQL equivalentes para tus alertas:

```sql
-- dead-letter de la última hora, por endpoint
SELECT endpoint_id, count(*) FROM webhook_delivery
 WHERE status = 'failed' AND last_attempt_at > now() - interval '1 hour' GROUP BY 1;

-- retraso: la entrega pendiente más vieja (debería ser de segundos)
SELECT now() - min(next_attempt_at) AS atraso FROM webhook_delivery
 WHERE status = 'pending' AND next_attempt_at <= now();
```

Un ciclo que falla se registra como error (`Falló un ciclo del despachador de webhooks`) y se reintenta en el siguiente; una réplica caída suelta su lease a los 60 s y otra retoma. Despacho dedicado: `WEBHOOKS_DISPATCH_ENABLED=false` en los pods de API (genera un warning al arrancar) y `true` en los pods que despachan. `webhook_delivery` y `webhook_event` son tablas operativas sin trigger de auditoría de datos; el `payload` lleva ids públicos y, en `user.created`, el correo y el nombre: tratálo como dato personal en backups y accesos.

### Escalada por volumen del captcha

La PoW es un costo, no una prueba de humanidad: un bot paciente la resuelve y nunca falla. Para altas y logins configurá un gateway y revisá `escalation` del sitio ([4b §8.3](04b-api-administracion.md)). Los contadores por sitio e IP (hash con fecha, nunca la IP) viven en Redis con la ventana fija (`gdn:captcha:esc:*`); sin Redis, o si falla, son por pod y acotados en memoria, así que con varios pods el volumen efectivo es menor. Señales a mirar: eventos `issued` con `errorCode` `volume-escalated` o `gateway-forced` (la escalada actúa), `failed` con `volume-blocked` (429) y `gateway-client-failover-denied` (se agotó el cupo del navegador). `blockAt` está apagado por defecto: activalo solo si sabés que no hay NAT corporativa masiva delante.

### Batería red-team del captcha

`node/apps/auth-server/test/e2e/captcha-red-team.e2e-spec.ts` ejecuta como prueba automatizada los ataques anti-bot más comunes contra la API pública, por HTTP y sin tocar internals (proveedor del gateway simulado, sin red ni base). Cada caso afirma que el servidor rechaza o escala; si uno falla es un hallazgo del producto, no del test.

| Ataque                                                                                                                                  | Qué se afirma                                                                                                                                                                                                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Bot PoW con señales inventadas (issue, fuerza bruta, solve, redeem con `interacted`, `clickDelayMs`, `pointerMoves`, `webdriver:false`) | El escalón y los bits suben con el volumen y no bajan. Con gateway, desde `requireGatewayAt` solo se emite `gateway` y no se acuñan más tokens. Sin gateway, termina en el tope local endurecido y `blockAt` responde 429 con `Retry-After` (también en solve y redeem) hasta que pasa la ventana |
| Abuso del failover del navegador                                                                                                        | Solo los primeros `failoverQuota` se aceptan (PoW endurecida); luego `gateway-client-failover-denied` y se sigue exigiendo gateway sin consultar al proveedor                                                                                                                                     |
| Forja y manipulación                                                                                                                    | Token GCT-1 inventado o alterado, desafío o ticket con un byte cambiado, reuso, sitekey inexistente, hostname ajeno y secret inválida: rechazo genérico sin filtrar datos                                                                                                                         |
| Spoofing de IP y User-Agent                                                                                                             | Sin `TRUSTED_PROXIES`, variar `X-Forwarded-For`, `X-Real-IP`, `Forwarded` y `User-Agent` no evade la escalada ni el rate limit por sitio                                                                                                                                                          |
| Cuerpo grande                                                                                                                           | Más de `BODY_LIMIT_BYTES` en issue, solve, siteverify y alta: 413 `problem+json`, nunca 500                                                                                                                                                                                                       |
| Honeypot                                                                                                                                | Lleno al resolver no da ticket; lleno al emitir no recibe el desafío más fácil                                                                                                                                                                                                                    |
| Reglas de email M2M                                                                                                                     | Sin credencial o con credencial basura: 401 genérico e indistinguible entre cliente inexistente y secreta errónea                                                                                                                                                                                 |
| Rate limit por sitio                                                                                                                    | `issuePerMinute` da 429 con `Retry-After` acotado a 60 s y se recupera al pasar la ventana                                                                                                                                                                                                        |

La enumeración de cuentas en alta y recupero y el `aliasPolicy: deny` ya están cubiertos en `account.e2e-spec.ts` y `email-rules.e2e-spec.ts`, y el spec los referencia en vez de duplicarlos. Para correrlo solo (sin servicios externos):

```bash
cd node/apps/auth-server
pnpm exec vitest run test/e2e/captcha-red-team.e2e-spec.ts --maxWorkers=1 --coverage.enabled=false
```

Corre también en CI con el resto de los e2e, y con `E2E_REAL_DB=1` contra PostgreSQL y Redis reales.

### Pentest antes de desplegar

El kit [`docs/security/pentest/`](../security/pentest/README.md) permite que tu equipo pruebe guardian en un entorno propio y descartable antes de producción: [alcance y reglas](../security/pentest/ALCANCE.md), [checklist ASVS 5.0 nivel 2](../security/pentest/CHECKLIST-ASVS-L2.md) con evidencia del código y [plan de pruebas manuales](../security/pentest/PLAN-DE-PRUEBAS.md) priorizado por riesgo.

**En local** (compose, sin tocar nada real):

```bash
export GUARDIAN_SEED_ADMIN_EMAIL=admin@example.com
export GUARDIAN_SEED_ADMIN_PASSWORD="$(openssl rand -base64 24)"
export GUARDIAN_ROOT_V1="$(openssl rand -hex 32)" POSTGRES_PASSWORD="$(openssl rand -hex 16)"
F="-f docker-compose.yml -f deploy/docker/compose.pentest.yaml"
docker compose $F --profile standalone up -d --build --wait
node scripts/pentest-api-checks.mjs http://127.0.0.1:3000     # API sin credenciales (401/403, CORS, discovery, JWKS)
docker compose $F --profile standalone down -v
```

**En CI** (efímero, enmascara los secretos y sube los reportes como artefacto):

```bash
gh workflow run pentest.yml --ref <rama>
```

`.github/workflows/pentest.yml` corre a pedido y una vez por semana (no en cada PR): levanta la imagen `standalone` desde el código, ejecuta `scripts/pentest-api-checks.mjs`, OWASP ZAP baseline sobre login-ui y admin-console (imagen fijada por versión y digest, reglas y excepciones justificadas en `.zap/rules.tsv`) y la batería red-team del captcha de arriba. No usa `zap-api-scan` (el servidor no publica un OpenAPI), ni `testssl` (prueba por HTTP): TLS, HSTS y `TRUSTED_PROXIES` se verifican en tu staging (caso PT-37 del plan). Criterio de salida: 0 críticos o altos abiertos y plan para los medios.

### Un solo servicio (imagen `standalone`)

Si corrés `guardian-standalone` (capítulo [1](01-instalacion.md#despliegue-en-un-solo-servicio-free-tier)): el arranque registra `Startup` con el avance de `migrate deploy` y del seed (solo estados y conteos); un fallo sale con código 1 y la plataforma reinicia el servicio. `/health/live` es el chequeo del contenedor; `/health/ready` informa `redis: "memory"` cuando no hay Redis. Sin Redis y con una instancia, los contadores en memoria se reinician con cada arranque (incluido el cold start). Memoria: el heap de V8 está acotado con `NODE_OPTIONS=--max-old-space-size=320`; si el servicio reinicia por OOM, bajá `connection_limit` o subí el plan antes de subir el heap.

### Qué alertar

| Señal                                                                    | Umbral sugerido                             | Por qué                                                                                                                                   |
| ------------------------------------------------------------------------ | ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `/health/ready` en 503                                                   | 2 fallos consecutivos                       | Base, clave de firma o Redis caídos                                                                                                       |
| Pods reiniciando                                                         | más de 2 en 10 min                          | ConfigError o falla de KCV al arrancar                                                                                                    |
| 401/403 de `/oauth2/token`                                               | pico sobre la línea base                    | Credenciales rotadas sin actualizar, o ataque                                                                                             |
| 429                                                                      | sostenido                                   | Rate limit o bloqueo por IP activo                                                                                                        |
| Eventos `failed` con `volume-blocked` o `gateway-client-failover-denied` | pico sobre la línea base                    | Un bot que resuelve topó la escalada por volumen (ver [4b §8.3](04b-api-administracion.md)) o una NAT comparte IP: revisá `blockAt`       |
| `POST .../audit/verify` o `.../data-audit/verify` con `ok: false`        | cualquiera                                  | Posible manipulación de la auditoría: incidente                                                                                           |
| Edad de la clave de firma activa                                         | mayor a `SIGNING_KEY_ROTATION_DAYS` + 1 día | La rotación automática no está corriendo                                                                                                  |
| Entregas de webhook `failed` (dead-letter) nuevas                        | cualquiera, por endpoint                    | Tu receptor rechaza o está caído más tiempo que los reintentos: reentregá desde el panel tras corregirlo ([14.7](14-eventos-webhooks.md)) |
| Entrega de webhook `pending` más vieja                                   | mayor a 15 min                              | El despachador no corre (`WEBHOOKS_DISPATCH_ENABLED=false` en todos los pods), la base está lenta o hay un endpoint pausado con cola      |
| CronJob `guardian-purge` fallido                                         | 1 ejecución                                 | Las tablas efímeras crecen                                                                                                                |
| HPA en el máximo                                                         | sostenido                                   | Revisar primero Argon2id (CPU) antes de subir el tope                                                                                     |

## 12.3 Rotaciones

```mermaid
flowchart LR
  subgraph auto [Automáticas]
    S[Claves de firma<br/>cada SIGNING_KEY_ROTATION_DAYS]
  end
  subgraph manual [Con procedimiento]
    M[Master key<br/>anual o ante incidente]
    K[KEK<br/>anual o baja de custodio]
    C[Credenciales M2M<br/>por política o filtración]
    W[Sitekey y secreta de captcha<br/>por política o abuso]
  end
  M -->|provider db| R[re-cifrado de lo envuelto]
  K --> RW[guardian-kek-rewrap]
```

### Claves de firma (JWKS)

Automática (`SIGNING_ROTATION_ENABLED=true` por defecto): la clave siguiente se pre-publica como `pending` en la JWKS y recién después se activa; la anterior queda publicada hasta que vencen los tokens que firmó. Un advisory lock evita rotaciones dobles entre réplicas.

```bash
curl -s https://auth.example.com/.well-known/jwks.json   # activa y, durante la rotación, la pendiente
```

Variables: `SIGNING_ALG` (`ES256` o `RS256`), `SIGNING_KEY_ROTATION_DAYS` (1 a 365, por defecto 30), `SIGNING_ROTATION_CHECK_SECONDS` (60 a 86400, por defecto 3600). Los adapters cachean la JWKS (`JWKS_CACHE_SECONDS`): dejá pasar un ciclo antes de retirar la anterior.

Rotación y retiro **a pedido** por API o por consola (pantalla "Claves de firma"), con permisos de plataforma y step-up MFA: `GET /v1/admin/signing-keys` lista estados sin material privado; `POST /v1/admin/signing-keys/rotate` **pre-publica** la clave siguiente en la JWKS (se activa pasado el margen de `2 x JWKS_CACHE_SECONDS`); `POST /v1/admin/signing-keys/:kid/retire` cancela una pendiente o corta ya la publicación de una retirada (clave comprometida). La activa no se retira: primero se rota. Detalle en [4b, sección 20](04b-api-administracion.md). El procedimiento de emergencia completo está en [OPERATIONS.md](../OPERATIONS.md) (sección 6).

### Master key

Con `env`/`file`: ceremonia (Shamir o XOR con `guardian-keyceremony`), cargar la versión nueva junto a la vieja, reiniciar y dejar que el CronJob `guardian-master-keys-retire` (`maintenance.js master-keys-sync`) refleje los estados. Pasos completos en [OPERATIONS.md](../OPERATIONS.md) (sección 3).

Con `db` todo se hace por API, con permisos de plataforma, step-up MFA (ventana de 900 s) y maker-checker:

```mermaid
sequenceDiagram
  autonumber
  participant A as Operador (maker)
  participant S as auth-server
  participant B as Segunda persona (checker)
  A->>S: POST /v1/admin/master-keys (master-keys:rotate)
  S-->>A: 202 requestId, version, kcv (ROOT nueva, pending)
  B->>S: POST /v1/admin/tenants/:tenantId/maker-checker/:requestId/approve
  S->>S: pending pasa a active, la anterior queda verify-only
  A->>S: POST /v1/admin/master-keys/verify
  S-->>A: KCV recalculado vs guardado vs memoria
  A->>S: POST /v1/admin/master-keys/1/retire (master-keys:retire)
  S-->>A: 202 (422 MASTER_KEY_IN_USE si hay material atado)
  B->>S: POST .../maker-checker/:requestId/approve
  S->>S: job de re-cifrado y marca retired
```

| Acción                                | Endpoint                                     | Permiso              |
| ------------------------------------- | -------------------------------------------- | -------------------- |
| Listar versiones                      | `GET /v1/admin/master-keys`                  | `master-keys:read`   |
| Rotar                                 | `POST /v1/admin/master-keys`                 | `master-keys:rotate` |
| Verificar (`{"version": n}` opcional) | `POST /v1/admin/master-keys/verify`          | `master-keys:verify` |
| Retirar una `verify-only`             | `POST /v1/admin/master-keys/:version/retire` | `master-keys:retire` |

El retiro responde 422 `MASTER_KEY_IN_USE` con el recuento por tabla si quedan secretos de cliente, API credentials, sitios de captcha, tokens, códigos o sesiones vivos atados a esa versión: dejalos vencer, rotalos o dalos de baja y reintentá. Para lanzar el re-cifrado a mano: `node dist/cli/maintenance.js master-keys-reencrypt`.

### KEK (provider `db`)

1. Montar la KEK nueva junto a la vieja: `GUARDIAN_KEK_FILES=1:/run/secrets/kek_v1,2:/run/secrets/kek_v2` (hex de 32 bytes por archivo) y reiniciar o esperar la relectura (`MASTER_KEY_RELOAD_SECONDS`, 5 a 3600, por defecto 30).
2. Ensayo y ejecución del re-cifrado de todas las ROOT, en una sola transacción:

```bash
node dist/cli/kek-rewrap.js --to-kek 2 --dry-run
node dist/cli/kek-rewrap.js --to-kek 2        # alias: guardian-kek-rewrap
```

3. Retirar la KEK vieja del entorno solo cuando ningún backup la necesite.

`GUARDIAN_KEK_V<n>` es solo para desarrollo: en producción se rechaza salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true`.

### Credenciales M2M

Rutas bajo `/v1/admin/tenants/:tenantId/api-clients`:

| Acción                                                                 | Ruta                                      |
| ---------------------------------------------------------------------- | ----------------------------------------- |
| Regenerar el secreto (`basic`, `client_secret_*`), con gracia opcional | `POST /:clientId/secret/regenerate`       |
| Listar credenciales                                                    | `GET /:clientId/credentials`              |
| Emitir una credencial                                                  | `POST /:clientId/credentials`             |
| Rotar una credencial                                                   | `POST /:clientId/credentials/:kid/rotate` |
| Revocar una credencial                                                 | `POST /:clientId/credentials/:kid/revoke` |

El secreto se muestra una sola vez. La revocación se propaga a los validadores por SSE y por el feed de polling (retención del feed: `CREDENTIAL_EVENT_RETENTION_SECONDS`, 3600 a 2592000, por defecto 604800).

### Sitekey y secreta de captcha

`POST /v1/admin/tenants/:tenantId/captcha-sites/:siteId/rotate-secret` y `.../rotate-sitekey`. Usá el período de gracia solo si no hay abuso activo. Cada rotación acepta `{ "graceHours": 0..168 }` para elegir la gracia de esa rotación (`0` corta la anterior al instante, ideal ante una filtración; sin valor rige `CAPTCHA_SECRET_GRACE_SECONDS` o `CAPTCHA_SITEKEY_GRACE_SECONDS`) y la elegida queda en la auditoría. El panel tiene el campo "Gracia al rotar".

### GitOps con Argo CD (seed declarativo)

Los sitios de captcha (y el resto del seed) se pueden gestionar desde Git con `guardian-seed` y `captchaSites` (ver [01-instalacion](01-instalacion.md), "Sitios de captcha declarativos"). El flujo:

```mermaid
flowchart LR
    G[Git: manifiestos + referencia al Secret] --> A[Argo CD sync]
    V[(Vault / ExternalSecrets / sops)] --> S[Secret guardian-seed: seed.json + admin-password]
    A --> D[Deployment auth-server + migraciones]
    D --> J[Job guardian-seed PostSync]
    S --> J
    J -->|transacción única, actor system:guardian-seed| DB[(PostgreSQL captcha_site)]
    J -->|solo sitios nuevos, 0600| O[seed-out: sitekey y secreta]
    O --> P[Publicación a Vault / entrega a la app]
```

1. El `seed.json` se guarda en un **Secret** (sops o ExternalSecrets): contiene respuestas de riddles en claro. En Git puede quedar sin `answers` tras la primera carga (se conservan).
2. El Job corre **PostSync**: migraciones y server ya aplicados. Es idempotente: si nada cambió, no escribe (`aud_version` no se mueve) y el log dice `unchanged`.
3. Un error de validación o falta de destino de secretas termina en **exit 2** sin escribir nada; el hook queda `Failed` y el sync lo muestra.
4. Las secretas de sitios nuevos solo existen en `seed-out`. El emptyDir del componente muere con el pod: para conservarlas, reemplazalo por un PVC o publicá el archivo desde un segundo contenedor del mismo Job. Si se pierden, `rotate-secret` emite una nueva.

Hook de ejemplo (`deploy/k8s/components/seed/argocd-hook.example.yaml`), aplicado como patch del overlay:

```yaml
patches:
  - target: { kind: Job, name: guardian-seed }
    patch: |-
      - op: add
        path: /metadata/annotations
        value:
          argocd.argoproj.io/hook: PostSync
          argocd.argoproj.io/hook-delete-policy: BeforeHookCreation,HookSucceeded
```

`BeforeHookCreation` recrea el Job en cada sync (un Job es inmutable); con `HookSucceeded` se limpia al terminar bien.

### Simular el seed (dry-run) sin shell

Antes de aplicar un `seed.json` nuevo contra una base real, simulalo. El modo lo deciden la bandera `--dry-run` **o** la variable `GUARDIAN_SEED_DRY_RUN=true` (cualquiera de las dos lo activa; `GUARDIAN_SEED_DRY_RUN` con otro valor que no sea `true`/`false` sale con exit 2 sin tocar nada):

| Dónde                                                            | Cómo                                                                                                                                  |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| PaaS sin shell (job one-shot de Render, Railway, Fly, Cloud Run) | Variable `GUARDIAN_SEED_DRY_RUN=true` en el job y comando `node dist/cli/seed.js`. Para aplicar, quitá la variable y volvé a correrlo |
| Docker                                                           | `docker run --rm ... --entrypoint /nodejs/bin/node <imagen> dist/cli/seed.js --dry-run` (o `-e GUARDIAN_SEED_DRY_RUN=true`)           |
| Kubernetes / Argo CD                                             | `GUARDIAN_SEED_DRY_RUN: "true"` en el `env` del Job (por ejemplo en un overlay de prueba)                                             |

Leé la salida: la **primera** línea dice el modo (`"dryRun":true` = simulación) y la **última** lo confirma (`"Seed (dry-run): nada se escribió"` frente a `"Seed aplicado"`). Si la primera línea dice `"dryRun":false`, va a escribir.

No uses `node -e 'process.argv.push("--dry-run"); require("/app/dist/cli/seed.js")'`: con `-e` no hay script en `argv[1]`, así que el `--dry-run` empujado queda en la posición 1 y la CLI lee desde la 2. En versiones anteriores a 1.16.0 eso **aplicaba el seed de verdad**; desde 1.16.0 la CLI lo detecta y lo trata como dry-run, pero la forma soportada es la bandera después del script o la variable.

## 12.4 Auditoría y verificación de cadenas

Hay dos registros append-only y encadenados:

| Registro         | Qué guarda                                                                                                                | Consulta                                                                                                                                                                             | Verificación                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| `audit_event`    | Eventos de seguridad (login, MFA, tokens, credenciales, master key, maker-checker) con código, `traceId` y detalle tipado | `GET /v1/admin/tenants/:tenantId/audit` (`audit:read`; filtros por código, actor, rango y `traceId`; `includeData=true` suma los cambios de datos y exige también `data-audit:read`) | `POST /v1/admin/tenants/:tenantId/audit/verify` (`audit:verify`)  |
| `data_audit_log` | Cada alta, cambio o baja de las tablas de configuración, con `old_data`/`new_data` redactados                             | `GET /v1/admin/tenants/:tenantId/data-audit` (`data-audit:read`; filtros `table`, `recordId`, `actor`, `from`, `to`, `before`, `limit` hasta 100)                                    | `POST /v1/admin/platform/data-audit/verify` (`data-audit:verify`) |

```mermaid
flowchart LR
  T[Trigger fn_guardian_data_audit] --> L[(data_audit_log<br/>cadena global + cadena por registro)]
  L -->|cada GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS| J[job de anclaje]
  J -->|cabeza sellada con HMAC<br/>de clave derivada de la master key| E[(audit_event<br/>cadena de hashes)]
  V[POST data-audit/verify] --> L
  V --> E
```

- El anclaje sale del servidor cada `GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS` (60 a 86400, por defecto 300) si `GUARDIAN_DATA_AUDIT_ANCHOR_ENABLED=true`. Para forzarlo, por ejemplo desde un CronJob: `node dist/cli/maintenance.js data-audit-anchor`.
- Quién cambia viaja en la transacción: el actor sale del token, y el motivo del encabezado opcional `X-Change-Reason` (hasta 200 caracteres; en el `PATCH` de sitios de captcha también el campo `reason` del body, que tiene prioridad). Sin contexto, el actor es `system:<application_name>`.
- Un resultado `ok: false` en cualquiera de las verificaciones se trata como manipulación: runbook de [OPERATIONS.md](../OPERATIONS.md) (sección 6). La cadena de `audit_event` acepta eventos `v1` y `v2` mezclados.
- Para ocultar una columna más de `old_data`/`new_data`, insertar en `data_audit_redaction (table_name, column_name)`.

Verificación periódica sugerida (diaria):

```bash
curl -fsS -X POST https://auth.example.com/v1/admin/platform/data-audit/verify \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

## 12.5 Retención y purga

El job de purga corre en el server (`PURGE_ENABLED`, por defecto `true`) o, en Kubernetes, como CronJob `guardian-purge` (`17 * * * *`) con `PURGE_ENABLED=false` en los pods. Usa un advisory lock: solo un proceso purga a la vez. A mano: `node dist/cli/maintenance.js purge`.

| Qué                                       | Variable                             | Rango          | Defecto |
| ----------------------------------------- | ------------------------------------ | -------------- | ------- |
| Frecuencia de la purga                    | `PURGE_INTERVAL_SECONDS`             | 60 a 86400     | 3600    |
| Refresh tokens vencidos (retención extra) | `PURGE_REFRESH_RETENTION_SECONDS`    | 0 a 2592000    | 604800  |
| `data_audit_log`                          | `GUARDIAN_DATA_AUDIT_RETENTION_DAYS` | 1 a 36500      | 365     |
| Eventos de credenciales (feed)            | `CREDENTIAL_EVENT_RETENTION_SECONDS` | 3600 a 2592000 | 604800  |
| Entregas y eventos de webhook             | `WEBHOOKS_RETENTION_DAYS`            | 1 a 3650       | 30      |
| Métricas horarias de captcha              | `CAPTCHA_METRICS_RETENTION_DAYS`     | 1 a 365        | 30      |
| Eventos de captcha por sitio              | `CAPTCHA_EVENTS_RETENTION_DAYS`      | 1 a 365        | 30      |

Los eventos de captcha (`captcha_event`) se purgan por `ts` con la misma tarea. Se escriben con buffer en memoria (cada 2 s o 200 eventos): ante la caída de un pod se pierde, a lo sumo, ese buffer; no es un registro de auditoría. Si la tabla crece por un ataque, bajá la retención (el borrado es por rango de `ts`, con índice).

**Privacidad: IP y User-Agent en claro (encendidos por defecto desde 1.13.0).** `captcha_event` guarda `ipH` (HMAC de la IP con la fecha, que no se puede revertir ni cruzar entre días), navegador y sistema en categorías gruesas y, salvo que el sitio los apague (`events.storeClientIp` / `events.storeUserAgent`), `ip` y `user_agent` en claro para investigar abusos. Son **datos personales**:

- guardian no decide la **base legal** ni redacta el aviso de privacidad: esa responsabilidad es de quien opera el sitio. Si no tenés un motivo concreto (seguridad, prevención de fraude) para conservarlos, apagalos; si los conservás, documentalo en tu política;
- definí una **retención corta**: `events.retentionDays` (1 a 365) en el sitio. La purga borra los eventos del sitio más viejos que `min(events.retentionDays, CAPTCHA_EVENTS_RETENTION_DAYS)`; un valor mayor al global no lo alarga (aplica el global) y los eventos viejos del sitio se van completos, no solo la IP;
- apagar la opción solo frena los **nuevos** eventos. Lo ya guardado se borra con `POST .../events/clear-client-data` (o el botón "Borrar IP y User-Agent ya guardados" de la configuración del sitio), que deja el resto del evento y su `ipH`, y queda auditado (`CAPTCHA_CLIENT_DATA_CLEARED`);
- el acceso a esos datos es el permiso `captcha:read`; restringilo como al resto de los datos personales y no los expongas en logs ni dashboards. El servidor nunca los escribe en sus logs.

Los sitios con `events.retentionDays` se revisan en cada corrida de la purga (se lee la configuración de todos los sitios y se decide en memoria).

La purga elimina además filas vencidas de jti, PAR, interacciones OAuth, códigos de autorización, tokens de usuario, transacciones de federación, sesiones SSO, tokens revocados, redenciones y fallos de captcha y bloqueos por IP. La única excepción al append-only de `data_audit_log` es esta purga por retención, que recorta el prefijo más viejo. La purga no toca `audit_event`.

## 12.6 Backups y restauración

**Respaldar:** PostgreSQL (`pg_dump --format=custom` diario, más WAL/PITR si el proveedor lo ofrece; sugerencia 7 diarios, 4 semanales, 6 mensuales), la configuración en git y los manifiestos de secretos. Redis no se respalda. Objetivos sugeridos: RPO 24 h (1 h con PITR), RTO 2 h.

**Regla de oro:** la base y el material que abre la base nunca viajan juntos.

| Provider       | Qué hace falta además del dump                                                                                                                    |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `env` / `file` | Las ROOT (por shares, ver ceremonia) de la versión que usa el backup                                                                              |
| `db`           | La **KEK** con la versión (`kek_version`) con la que se envolvieron las ROOT. Conservar las KEK viejas mientras exista un backup que las necesite |

Restauración:

```mermaid
flowchart TD
  A[Base limpia + pg_restore] --> B[Reunir quórum y reconstruir ROOT o KEK]
  B --> C[Verificar KCV contra el acta]
  C --> D[Desplegar overlay con esa master key]
  D --> E[Job de migraciones: prisma migrate deploy]
  E --> F{GET /health/ready}
  F -->|200| G[Reaplicar revocaciones posteriores al backup]
  F -->|503| H[Ver troubleshooting]
```

Tras restaurar, los tokens emitidos después del backup se invalidan y lo revocado después del backup vuelve a estar vigente: reaplicá las revocaciones o rotá las credenciales afectadas. Probá la restauración al menos cada trimestre en un ambiente aparte.

## 12.7 Troubleshooting

```mermaid
flowchart TD
  S[Síntoma] --> Q1{El pod arranca?}
  Q1 -->|no| C1[Leer el log: ConfigError o error de master key]
  Q1 -->|si| Q2{/health/ready?}
  Q2 -->|503| C2[Ver checks: database, signingKey, redis]
  Q2 -->|200| Q3{Qué código devuelve?}
  Q3 -->|401| C3[Credencial, firma o token vencido]
  Q3 -->|403| C4[Falta permiso o step-up]
  Q3 -->|429| C5[Rate limit o bloqueo por IP]
```

| Síntoma                                                                    | Causa probable                                                                                                                       | Solución                                                                                                                                                                                                                                                        |
| -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Arranque falla con `Configuración inválida: ...` (`ConfigError`)           | Variable fuera de rango o ausente. El mensaje lista nombres, nunca valores                                                           | Corregir las variables listadas ([03-configuracion](03-configuracion.md))                                                                                                                                                                                       |
| `MASTER_KEY_PROVIDER=env no se permite en producción`                      | Provider `env` en `NODE_ENV=production`                                                                                              | Usar `file`, `pkcs11` o `db`; o `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION=true` bajo tu responsabilidad                                                                                                                                                               |
| `MASTER_KEY_PROVIDER=db requiere GUARDIAN_KEK_FILES o GUARDIAN_KEK_V<n>`   | Falta la KEK                                                                                                                         | Montar el archivo y definir `GUARDIAN_KEK_FILES`                                                                                                                                                                                                                |
| `GUARDIAN_KEK_V<n> no se permite en producción`                            | KEK por variable en producción                                                                                                       | Pasar a `GUARDIAN_KEK_FILES`                                                                                                                                                                                                                                    |
| `ISSUER_URL es obligatoria en producción` / `debe ser https en producción` | Falta o es http                                                                                                                      | Definirla con https (también `LOGIN_UI_URL` y `ADMIN_CONSOLE_URL`)                                                                                                                                                                                              |
| Arranque falla con `MASTER_KEY_KCV_MISMATCH`                               | KEK equivocada o ROOT distinta de la guardada (con cualquier provider: `env`, `file` o `db`; el KCV registrado nunca se sobrescribe) | Montar la KEK/ROOT correcta; comparar con el acta. No forzar                                                                                                                                                                                                    |
| Arranque falla con `MASTER_KEY_NOT_WRAPPED` o `MASTER_KEY_MISSING`         | Fila sin ROOT envuelta o versión ausente                                                                                             | Importar con `master-key-import.js` o restaurar el backup correcto ([migración env a db](../MIGRATION-MASTER-KEY-DB.md))                                                                                                                                        |
| Base vacía con provider `db` y el arranque falla                           | No hay versión y el bootstrap está apagado                                                                                           | Primer arranque con `GUARDIAN_MASTER_KEY_BOOTSTRAP=true`; apagarlo después                                                                                                                                                                                      |
| `/health/ready` 503 con `signingKey: down`                                 | Sin clave de firma activa (base nueva o restaurada)                                                                                  | Verificar migraciones y esperar el chequeo de rotación; revisar logs                                                                                                                                                                                            |
| `/health/ready` 503 con `redis: down`                                      | `GUARDIAN_REDIS_URL` configurada pero inalcanzable                                                                                   | Restablecer Redis, o quitar la variable para usar memoria por pod                                                                                                                                                                                               |
| Warning `Redis no configurado: se usa memoria por pod`                     | Sin `GUARDIAN_REDIS_URL`                                                                                                             | Esperado en un solo pod; con varias réplicas los límites y contadores no se comparten                                                                                                                                                                           |
| 401 en `/oauth2/token` con `invalid_client`                                | `client_id` o secreto incorrecto, secreto rotado, cliente suspendido o vencido                                                       | Regenerar o rotar la credencial; revisar `status` y `expiresAt`                                                                                                                                                                                                 |
| 400 `invalid_grant`                                                        | Código usado dos veces, vencido (`AUTH_CODE_TTL_SECONDS`) o `code_verifier` incorrecto                                               | Reintentar el flujo completo                                                                                                                                                                                                                                    |
| 401 con `insufficient_user_authentication`                                 | El endpoint exige `acr` o `max_age` mayores                                                                                          | Repetir el login con MFA (step-up)                                                                                                                                                                                                                              |
| 403 en la API de administración                                            | Falta el permiso `recurso:acción` del endpoint                                                                                       | Asignar el rol o permiso; el 404 equivale a "no existe o no es tuyo"                                                                                                                                                                                            |
| 429 con `Retry-After`                                                      | Rate limit (`THROTTLE_LIMIT`, `FORM_THROTTLE_LIMIT`) o bloqueo progresivo por IP (`IP_LOCKED`)                                       | Esperar `Retry-After`; revisar `TRUSTED_PROXIES`: si la IP real no se toma de `X-Forwarded-For`, todos los usuarios comparten la IP del proxy (rangos por plataforma: [3.20](03-configuracion.md#320-trusted_proxies-por-plataforma-de-dónde-sacar-los-rangos)) |
| Usuario bloqueado                                                          | Superó `maxFailedAttempts` (política del tenant o `LOGIN_MAX_FAILED_ATTEMPTS`)                                                       | Esperar `lockoutSeconds`, o ajustar la política (`PUT .../login-policy`)                                                                                                                                                                                        |
| Errores CORS en el navegador                                               | Origen fuera de `CORS_ALLOWED_ORIGINS`                                                                                               | Agregarlo (`esquema://host[:puerto]`, sin path)                                                                                                                                                                                                                 |
| Fuente web no carga                                                        | Origen fuera de `GUARDIAN_BRANDING_FONT_ORIGINS` o del CSP de la UI                                                                  | Agregarlo a ambos (`GUARDIAN_CSP_FONT_ORIGINS`)                                                                                                                                                                                                                 |
| Los validadores aceptan tokens viejos                                      | Caché de JWKS                                                                                                                        | Esperar `JWKS_CACHE_SECONDS`                                                                                                                                                                                                                                    |
| `audit/verify` con `ok: false`                                             | Manipulación o restauración parcial                                                                                                  | Tratar como incidente ([OPERATIONS.md](../OPERATIONS.md), sección 6)                                                                                                                                                                                            |
| Retiro de master key 422 `MASTER_KEY_IN_USE`                               | Material vivo atado a esa versión                                                                                                    | Dejar vencer, rotar o dar de baja y reintentar                                                                                                                                                                                                                  |
| El job de purga no avanza                                                  | Otro proceso tiene el advisory lock, o falla el CronJob                                                                              | Ver `kubectl -n guardian-<env> logs job/<nombre>`                                                                                                                                                                                                               |

Comprobaciones tras cada despliegue:

```bash
kubectl -n guardian-prod get pods,hpa,pdb
kubectl -n guardian-prod logs job/guardian-migrate
curl -fsS https://auth.example.com/health/ready
```

## 12.8 CI y promociones

El flujo de ramas es `feature → develop → qa → master`. En develop se corre **todo** el CI; en qa y master se evita repetir lo pesado cuando el código ya pasó en develop y la promoción solo agrega archivos de release. Lo decide un guardián reutilizable: `.github/workflows/promotion-gate.yml` (job `promotion-gate`, salida `heavy`).

```mermaid
flowchart TD
  E[PR o push] --> B{Rama destino}
  B -->|develop u otra| H[heavy true: todo corre]
  B -->|qa o master| V{FULL_CI_QA o FULL_CI_MASTER es true?}
  V -->|si| H
  V -->|no| D{Ancestro de develop con ci-deploy, security y ci-node en success?}
  D -->|no o no se pudo verificar| H
  D -->|si| F{Solo cambian archivos de release?}
  F -->|no| H
  F -->|si| L[heavy false: se saltean los jobs pesados]
```

**Qué se saltea (solo si `heavy=false`):** el build de las imágenes y el humo con compose, el humo del standalone (`ci-deploy`: jobs `images` y `standalone`) y Trivy sobre las 3 imágenes (`security`: `trivy-image`). Son los jobs de 3 a 8 minutos.

**Qué nunca se saltea:** lint, typecheck y tests unitarios (`ci-node`, `ci-java`, `ci-spec`), integración y Playwright, CodeQL, Semgrep, gitleaks, pnpm audit, dependency review, `docs-snippets`, la guía PDF y, sobre todo, **`release`** (construye, firma y publica las imágenes en cada push a develop, qa y master).

**Condiciones para saltear (todas):**

1. La variable del ambiente no fuerza el CI completo.
2. El último commit de `develop` que es ancestro del head (`git merge-base`) tiene `ci-deploy`, `security` y `ci-node` en `success` en su **push a develop**.
3. `git diff --name-only <ese commit> <head>` toca solo la lista cerrada de archivos que escribe semantic-release: `CHANGELOG.md` (en cualquier nivel), `node/apps/*/package.json`, `node/packages/*/package.json`, `node/package.json` y `java/gradle.properties`; y en los manifiestos solo cambia la línea de versión.

Si cualquier condición falla, o no se puede verificar (API caída, falta un run, el CI de develop sigue en curso), el resultado es `heavy=true`: el gate falla siempre hacia la calidad. El motivo queda en el resumen del job (`$GITHUB_STEP_SUMMARY`): sha de develop usado, estado de cada workflow, archivos distintos y valor de la variable.

Los jobs pesados usan `if: needs.gate.outputs.heavy != 'false'` (incluye el caso de que el gate falle) y un job saltado cuenta como correcto para GitHub, así que ningún check queda pendiente (los rulesets del repo hoy no exigen checks por nombre).

### Forzar el CI completo por ambiente

```bash
gh variable set FULL_CI_QA --body true       # qa corre todo siempre
gh variable set FULL_CI_MASTER --body true   # master corre todo siempre
gh variable set FULL_CI_QA --body false      # vuelve al modo ahorro
gh variable delete FULL_CI_MASTER            # equivale a no definida
```

Develop siempre corre todo; no hay variable para él.

### Concurrencia

Cada workflow agrupa por `workflow + rama`. Solo los PR cancelan la corrida anterior (`cancel-in-progress` es `true` para `pull_request`); un push a develop, qa o master nunca cancela a otro, para no perder un release o una evidencia.

### Dependencias de CI con hashes

Los `pip install` de CI usan `--require-hashes` (`docs/examples/no-libs/python/requirements.txt` y `spec/reference/requirements-pq.txt`, generados con `pip-compile --generate-hashes` desde el `.in` del mismo directorio). Para actualizar una versión, editá el `.in` y regenerá el `.txt`.

## 12.9 Login con Google y con Apple: allowlist de salida y rotación de la clave `.p8`

### Allowlist de salida

El token endpoint y la JWKS de cada proveedor son llamadas de salida y deben estar en `OUTBOUND_ALLOWED_HOSTS` **antes** de crear la fuente (si no, la API responde 422 `config.tokenEndpoint` o `config.jwksUri`):

| Proveedor | Hosts                                                                |
| --------- | -------------------------------------------------------------------- |
| Google    | `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com` |
| Apple     | `appleid.apple.com`                                                  |

```bash
OUTBOUND_ALLOWED_HOSTS=accounts.google.com,oauth2.googleapis.com,www.googleapis.com,appleid.apple.com
```

La pantalla de la consola y `GET /v1/admin/tenants/:tenantId/identity-sources/presets` muestran esta lista por plantilla. El navegador del usuario visita `accounts.google.com` y `appleid.apple.com` por su cuenta; esa visita no pasa por la allowlist del servidor.

### Rotar la clave `.p8` de Apple

La `.p8` es el secreto de la fuente (cifrada con GEE-1, nunca se devuelve). Apple deja tener varias keys activas a la vez, así que la rotación no corta el servicio:

1. En Apple Developer creá una **key nueva** con "Sign in with Apple" y bajá su `.p8`; anotá su Key ID.
2. `PATCH /v1/admin/tenants/$T/identity-sources/$SRC` con el `config` actualizado (`keyId` nuevo; el resto igual) **y** `secret` = la `.p8` nueva, en la misma llamada (si no, el canje firmaría con la clave vieja bajo el `kid` nuevo). Exige step-up y valida que sea una EC P-256 (422 `secret` si no).
3. Probá un login con Apple. El `client_secret` se firma por canje, así que el cambio rige desde el siguiente login, sin reinicio.
4. Revocá la key vieja en Apple.

Si se compromete la `.p8`, revocala en Apple primero (corta el riesgo de inmediato) y después seguí los pasos 1 a 3. No hay caché que invalidar: nada del `client_secret` sobrevive 10 minutos.

### Revocaciones desde Apple y baja de usuarios

Cuando una persona revoca el acceso desde su ID de Apple, o borra su cuenta de Apple, Apple puede avisar por **notificaciones servidor a servidor**; guardian **no las recibe todavía** (recorte de esta versión). Mientras tanto, la cuenta sigue en guardian pero no puede volver a entrar por Apple (Apple deja de emitir códigos). Si la baja es obligatoria, desactivala desde Usuarios. Para Google no hay notificación equivalente.

### Rotar el secreto de cliente de Google

`PATCH` con `secret` nuevo (la consola de Google permite dos secretos activos a la vez: cargá el nuevo, probá y deshabilitá el viejo).

### Cookie de binding de la federación y `SameSite=None`

El login federado (Google, Apple y OIDC genérico) fija una cookie por transacción para que solo el navegador que lo inició pueda completarlo (defensa contra _login CSRF_, RFC 6749 §10.12; ver [5.8](05-flujos.md#58-usuarios-externos-federación-oidc-ldap-y-verificador-remoto)):

| Atributo   | Valor                                                                                                                                                      |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Nombre     | `__Secure-gd_fed_<id>`, con `<id>` = 12 caracteres del hash del `state` (varias pestañas en paralelo, una cookie cada una)                                 |
| Valor      | 256 bits aleatorios; en la base solo está su HMAC (dentro del secreto cifrado de la transacción)                                                           |
| Flags      | `HttpOnly; Secure`, sin `Domain`                                                                                                                           |
| `SameSite` | **`None`**: Apple devuelve el resultado con un `POST` cross-site (`response_mode=form_post`) y un navegador no envía cookies `Lax` ni `Strict` en ese caso |
| `Path`     | `/v1/federation/callback`: ninguna otra petición al servidor la recibe                                                                                     |
| `Max-Age`  | 600 s (la vida de la transacción); el callback la borra en éxito y en fallo                                                                                |

Requisitos de despliegue:

- `GET /v1/federation/start` y `/v1/federation/callback` se sirven desde el **origen del issuer** (`ISSUER_URL`) y el navegador debe poder llegar a ambos: el inicio es una navegación de nivel superior, no un `fetch` de login-ui, justamente para que la cookie quede en el origen del callback aunque `LOGIN_UI_URL` sea otro. En la imagen `standalone` (`SERVE_UI`) todo es un solo origen.
- Un proxy o CDN delante del auth-server no debe quitar `Set-Cookie` de `/v1/federation/start` ni `Cookie` en `/v1/federation/callback`, ni cachear esas rutas (las respuestas llevan `Cache-Control: no-store`).
- `Secure` exige https en producción (en desarrollo, `http://localhost` lo acepta el navegador). Un navegador que bloquee las cookies `SameSite=None` hace fallar el login con Apple: el síntoma es `federation-binding-mismatch` en el log del servidor (y un evento de auditoría `FEDERATION_BINDING_MISMATCH`) y el navegador en `/error`.
- Las transacciones creadas antes de actualizar a esta versión no tienen binding y fallan en genérico: el usuario solo repite el login.

### Cookie de la interacción (`__Secure-gd_ix_`)

Desde la oleada 20d **toda** interacción de login de navegador (no solo la federación) queda ligada al navegador que la inició. `GET /oauth2/authorize` fija una cookie por interacción y cada paso la exige ([5.3](05-flujos.md#binding-de-la-interacción-al-navegador-oleada-20d)).

| Atributo  | Valor                                                                                                                          |
| --------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Nombre    | `__Secure-gd_ix_<id corto>`: 12 caracteres del SHA-256 del `interaction_id` (no revela el id; no depende de la master key)     |
| Valor     | 256 bits aleatorios; en la base solo su HMAC (`oauth_interaction.browser_binding_hash`)                                        |
| Flags     | `HttpOnly; Secure`, sin `Domain`; `SameSite=Lax` (el último paso y el inicio de federación son navegaciones de nivel superior) |
| `Path`    | `/`: cubre `/v1/interactions`, `/v1/federation/start` y `/oauth2/authorize/resume`, que no comparten otro prefijo              |
| `Max-Age` | `INTERACTION_TTL_SECONDS`; se borra al completar la interacción en `resume`                                                    |
| Exentas   | Interacciones nativas (`/v1/native/login/*`): no hay navegador                                                                 |

Requisitos y operación:

- login-ui debe llamar al auth-server **desde el mismo origen o sitio** con rutas relativas (el comportamiento de fábrica, `credentials: "same-origin"`): la cookie viaja sola y la UI no necesitó cambios. Detrás de un proxy, no quites `Set-Cookie` de `/oauth2/authorize` ni de `/v1/device/verify`, ni `Cookie` en `/v1/interactions/*`, `/v1/federation/start` y `/oauth2/authorize/resume`.
- Desarrollo sin https: se sigue la convención del resto de las cookies (`Secure` con prefijo); `http://localhost` lo aceptan los navegadores actuales. En un host `http` que no sea `localhost` el navegador la descarta y **ningún login de navegador funciona**: usá https (o `localhost`).
- Un navegador que bloquea las cookies propias, o abrir el enlace de login en otro navegador o perfil, muestra la pantalla de «interacción expirada»: la persona repite el login desde la aplicación.
- **Al actualizar:** las interacciones que estaban en vuelo (TTL de 10 minutos por defecto) no tienen hash y se rechazan; la persona solo reinicia. La migración `20270104000000_interaction_browser_binding` agrega dos columnas (nula y booleana con default): compatible hacia atrás.
- **Auditoría:** cada rechazo es `INTERACTION_BINDING_MISMATCH` (acción `interaction.binding-mismatch`, resultado `denied`, actor `anonymous`) con la interacción (id interno) y el cliente, y **nunca** el valor ni el hash de la cookie ni el `interaction_id`. Pocos casos son navegadores con cookies bloqueadas; una ráfaga es un intento de login CSRF o de reuso de un `interaction_id` robado. Solo se audita una interacción **viva** (las inexistentes o vencidas dan el mismo 404 sin evento).
- Pruebas: los e2e simulan al navegador con `test/support/browser-jar.ts` (reenvía la cookie de esa interacción); `withoutBrowserJar` simula a otro navegador.

### Notificaciones de Apple: dónde configurar la URL

Para que guardian reciba los avisos de revocación de consentimiento y borrado de cuenta ([5.8](05-flujos.md#notificaciones-server-to-server-de-apple-oleada-20d)):

1. En la fuente Apple ya creada, anotá su **id público** (el `id` que devuelve la API de fuentes).
2. En [Apple Developer](https://developer.apple.com/account) → Certificates, Identifiers & Profiles → **Identifiers** → tu **Services ID** (el `clientId` de la fuente) → Configure Sign in with Apple → campo **Server-to-Server Notification Endpoint**.
3. Cargá `https://<tu-issuer>/v1/federation/apple/notifications/<id público de la fuente>` (por ejemplo `https://auth.example.com/v1/federation/apple/notifications/src_EXAMPLE`). Debe ser https con certificado público válido y accesible desde internet.
4. Si usás también el login nativo, los avisos de la app (bundle id) llegan al endpoint del **App ID**/Services ID que lo tenga configurado; el `aud` aceptado incluye `clientId`, `audiences` y `nativeClientIds` de la fuente.

Operación: el host de la JWKS de Apple (`appleid.apple.com`) ya está en la allowlist de salida del preset ([12.9](#129-login-con-google-y-con-apple-allowlist-de-salida-y-rotación-de-la-clave-p8)). La respuesta es `200` para cualquier notificación firmada válida, así que Apple no reintenta; un `400` en el panel de Apple suele ser una fuente equivocada en la URL (404), un `aud` que no es el Services ID, o un reloj del servidor desfasado más de 24 h. Cada notificación procesada queda auditada como `FEDERATION_APPLE_NOTIFICATION`; la revocación de sesiones genera `session.revoked` con `reason: "federation_revoked"`. Que el usuario local **no se borre** es deliberado: revisá en la consola a quién se le desvinculó la identidad y decidí si darlo de baja.

### Qué mirar si falla

El navegador siempre ve `error=federation_failed` (o la pantalla `/error` si falló el binding al navegador). El motivo está en el log del servidor (`Federación rechazada (<código>)`): `FEDERATION_SECRET` (la `.p8` no se pudo descifrar o no es una clave P-256), `FEDERATION_AUD`/`FEDERATION_ISS`/`FEDERATION_NONCE`, `FEDERATION_HD` (cuenta fuera del dominio de Workspace permitido), `federation-binding-mismatch` (el callback llegó sin la cookie de binding o con la de otra transacción: un enlace de login CSRF, otra pestaña/navegador o un navegador que bloquea `SameSite=None`; no se canjea el código). Cada desajuste queda **auditado** como `FEDERATION_BINDING_MISMATCH` (acción `federation.binding-mismatch`, resultado `denied`, actor `anonymous`) con el `source` (id público de la fuente) y la `interaction` (id interno de la interacción), y **nunca** el valor ni el hash de la cookie ni el `state`; muchos seguidos desde un mismo origen son una señal de intento de login CSRF o un error del IdP en el canje (`FEDERATION_NO_ID_TOKEN`, por ejemplo `invalid_client` si el Team ID, el Key ID o el Services ID no coinciden con los de Apple). Los eventos de auditoría relevantes son `JIT_PROVISIONED`, `JIT_DENIED` (`JIT_RULE_DENIED`, `JIT_EMAIL_CONFLICT`, `JIT_NO_EMAIL`) y `JIT_LINKED`.

## 12.10 Documentos legales: publicar una versión y operar la aceptación

**Publicar una versión nueva** (términos o privacidad) cambia lo que el login exige a todo el tenant, por eso pide MFA reciente (`acr` 2, 15 min) y queda auditado. Antes de publicar una versión **obligatoria**:

1. Dejá los textos finales publicados en una URL `https` estable (la versión guarda el enlace, no el contenido de la página: si el sitio cambia, cambia lo que ve quien aceptó; versioná también la página o publicá el texto corto en `content.<idioma>.text`).
2. Decidí la vigencia. Sin `effectiveFrom`, rige **ya** y la próxima vez que cada persona pida un código verá la pantalla. Para un aviso previo, programá una fecha (`effectiveFrom`, hasta 366 días): hasta entonces sigue la versión anterior.
3. Publicá (consola: **Documentos legales**, o `POST /v1/admin/tenants/$T/legal/documents`, [4b.23](04b-api-administracion.md#23-documentos-legales-y-aceptación-de-términos-por-tenant-oleada-19d)). El número de versión lo asigna el servidor.
4. Verificá con un usuario de prueba: login → pantalla de términos → aceptar. El conteo de la versión sube en el listado.

**Qué pasa con las sesiones abiertas.** Los access y refresh tokens ya emitidos siguen valiendo hasta su vencimiento: la exigencia se aplica al **pedir un código nuevo** (login, SSO, renovación interactiva). `prompt=none` de una app con sesión SSO recibe `consent_required` hasta que la persona acepte en un flujo interactivo: las apps con renovación silenciosa deben saber abrirlo.

**Equivocaste una versión.** No se edita: borrala (`DELETE`, con MFA) para que deje de contar (la vigencia vuelve a la anterior viva) y publicá la correcta. Las aceptaciones de la borrada se conservan. Restaurarla es `POST .../restore`.

**Para pausar la exigencia** sin borrar nada, publicá una versión nueva con `required: false` (informativa): no bloquea a nadie y la anterior queda como historial.

**Datos y retención.** `legal_acceptance` guarda `user_id`, documento, versión, vía y `accepted_at`: sin IP ni User-Agent. Es evidencia, así que la purga periódica **no** la toca; se elimina en cascada solo si se borra físicamente al usuario (hoy guardian solo hace borrado lógico de usuarios). Un trigger impide modificarla. La auditoría de datos cubre `legal_document` (columnas y trigger estándar) y el evento `LEGAL_ACCEPTED` queda en la cadena de auditoría. Ver el estado en el CSV (`legal:export`, auditado) o en el webhook `consent.accepted` ([capítulo 14](14-eventos-webhooks.md)).

**Troubleshooting.**

| Síntoma                                                     | Causa y remedio                                                                                                                 |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Nadie ve la pantalla de términos                            | No hay versión **obligatoria vigente**: revisá `state` (`scheduled`/`superseded`/`deleted`) y `required` en el listado          |
| Una app recibe `consent_required` con `prompt=none`         | Falta aceptar la versión vigente: abrir el flujo interactivo                                                                    |
| El alta responde 422 `TERMS_REQUIRED`                       | El cliente no envía `acceptedDocuments` con los ids de `GET /v1/tenants/:slug/legal` (o publicaron una versión durante el alta) |
| `resume` falla con `invalid_request` (`TERMS_NOT_ACCEPTED`) | Un cliente propio saltó la pantalla de términos: debe seguir el `next: "terms"` del login                                       |

## 12.11 Migrar usuarios desde otro sistema

Para pasar las personas de un sistema anterior a guardian **sin pedirles una contraseña nueva**, importá sus hashes tal como están: guardian los verifica en el primer ingreso y los reemplaza por Argon2id. La API es `POST /v1/admin/tenants/$T/users/import` ([4b.5.0](04b-api-administracion.md#50-importación-masiva-de-usuarios-con-hashes-heredados-oleada-20a)); la consola trae el mismo flujo en **Usuarios → Importar usuarios**.

```mermaid
sequenceDiagram
  participant A as Administración
  participant G as guardian
  participant U as Persona
  A->>G: POST users/import (dryRun: true)
  G-->>A: { created, skipped, rejected[] } sin escribir
  A->>G: POST users/import (dryRun: false)
  G-->>A: usuarios creados con el hash heredado
  U->>G: login con su contraseña de siempre
  G->>G: verifica el hash heredado (bcrypt, PBKDF2, scrypt)
  G->>G: lo reemplaza por Argon2id (sin renovar la edad de la contraseña)
  G-->>U: sesión iniciada
```

### Formatos aceptados

| Formato  | Ejemplo de forma                                              |
| -------- | ------------------------------------------------------------- |
| bcrypt   | `$2a$10$...`, `$2b$...`, `$2y$...` (costo 4 a 14)             |
| PBKDF2   | `$pbkdf2-sha256$i=600000$<sal>$<hash>` o `$pbkdf2-sha512$...` |
| scrypt   | `$scrypt$ln=15,r=8,p=1$<sal>$<hash>`                          |
| Argon2id | `$argon2id$v=19$m=19456,t=2,p=1$<sal>$<hash>`                 |

Todo lo demás (MD5 o SHA sin sal, phpass de WordPress, formatos propietarios) **no se acepta**: esa fila se importa sin `passwordHash` y la persona define su contraseña por **recuperación**. Los topes y el detalle de cada formato están en [4b.5.0](04b-api-administracion.md#50-importación-masiva-de-usuarios-con-hashes-heredados-oleada-20a).

### Cómo exportar y convertir (genérico)

1. **Exportá** de tu sistema una fila por persona con identificador, correo, nombre, si el correo está verificado y el hash **tal como está guardado**. Usá una cuenta de solo lectura y tratá el archivo como un secreto: **contiene hashes**; guardalo cifrado y borralo al terminar.
2. **Convertí** el hash al formato de la tabla si hace falta:
   - **bcrypt** (PHP `password_hash`, Laravel, Rails/Devise, Node `bcrypt`, Spring `BCryptPasswordEncoder`): ya sirve tal cual. Si tu sistema antepone un prefijo, **quitalo**: Spring Security con `DelegatingPasswordEncoder` guarda `{bcrypt}$2a$10$...` y se importa solo `$2a$10$...`.
   - **PBKDF2 de Django** (`pbkdf2_sha256$<iteraciones>$<sal>$<hash base64>`): la sal de Django es texto y va en base64 en el formato PHC. Con este fragmento:

     ```python
     import base64

     def django_a_phc(guardado: str) -> str:
         algoritmo, iteraciones, sal, resumen = guardado.split("$")
         # pbkdf2_sha256 -> sha256, pbkdf2_sha512 -> sha512
         digest = algoritmo.split("_", 1)[1]
         sal_b64 = base64.b64encode(sal.encode()).decode().rstrip("=")
         return f"$pbkdf2-{digest}$i={iteraciones}${sal_b64}${resumen.rstrip('=')}"

     # django_a_phc("pbkdf2_sha256$870000$Xy12AbCdEfGh$<base64>")
     # -> "$pbkdf2-sha256$i=870000$WHkxMkFiQ2RFZkdo$<base64>"
     ```

   - **passlib** (`$pbkdf2-sha256$29000$<sal>$<hash>`, base64 adaptado con `.`): ya sirve tal cual (guardian acepta con o sin `i=` y el alfabeto con `.`).
   - **Spring `{pbkdf2}` y `{scrypt}`, ASP.NET Identity y otros formatos binarios o hexadecimales**: no son PHC. Convertilos a PHC con un script equivalente al de Django si conocés sus parámetros (sal, iteraciones, longitud del resumen), o importá sin hash.
3. **Armá el JSON** (`{ "users": [ { "username", "email", "name", "passwordHash", "emailVerified", "roles" } ] }`) en lotes de **hasta 1000 filas** y subilo con `dryRun: true` primero: revisá `rejected` (cada fila con su motivo) hasta que quede vacío o aceptable.
4. **Importá de verdad** (`dryRun: false`). Volver a correr el mismo archivo es seguro: los que ya existen salen como `skipped` y no se pisan.

### Qué pasa después

- **Primer ingreso correcto**: la contraseña se verifica contra el hash heredado y se reescribe como Argon2id en el mismo login. A partir de ahí el hash heredado ya no existe en la base. La edad de la contraseña **no** se renueva (si usás `PASSWORD_MAX_AGE_DAYS`, cuenta desde el alta importada).
- **Ingreso fallido**: no cambia nada y cuenta como cualquier otro fallo (bloqueo por intentos incluido).
- **Sin `passwordHash`**: el usuario queda sin credencial y usa "Olvidé mi contraseña".
- **Quién no entra nunca** conserva el hash heredado: si querés cerrar el período de migración, listá los usuarios con `lastLoginAt: null` y forzá la recuperación o dalos de baja.
- **Seguridad del hash heredado**: bcrypt y PBKDF2 con pocas iteraciones son más débiles que Argon2id; guardian los acepta con topes para no habilitar un DoS (un costo o memoria desmedidos se rechazan en la importación: bcrypt ≤ 14, scrypt ≤ 256 MiB) y limita cuántas verificaciones heredadas corren a la vez (`LEGACY_HASH_MAX_CONCURRENCY`), pero no los endurece. Por eso conviene que migren pronto.

### Troubleshooting

| Síntoma                                                      | Causa y remedio                                                                                                              |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------- |
| `rejected` con `password_hash_unsupported`                   | Formato desconocido o fuera de los topes: quitá prefijos (`{bcrypt}`), convertí a PHC o importá sin hash                     |
| La persona importada no puede entrar con su clave de siempre | El hash exportado no era el de esa clave (o bcrypt con una clave de más de 72 bytes, que no se trunca): usar la recuperación |
| 401 `insufficient_user_authentication`                       | La importación pide MFA reciente (step-up): reautenticá con `acr_values=mfa&max_age=900`                                     |
| 413                                                          | El cuerpo supera `BODY_LIMIT_BYTES`: subilo (p. ej. `2097152`) o partí el archivo en lotes más chicos                        |
| 409                                                          | Carrera con otra alta del mismo correo: no quedó nada a medias, repetí el archivo                                            |

## 12.12 Salida a la red: anti-SSRF por IP

La salida del auth-server (IdP, verificador remoto, HIBP, Play Integrity, webhooks, captcha por gateway) aplica **dos** controles:

1. **Allowlist por nombre** (`OUTBOUND_ALLOWED_HOSTS`): sin ella no sale nada.
2. **Bloqueo por IP** (oleada 21e): la conexión resuelve el nombre y **rechaza el destino si CUALQUIERA de las direcciones no es pública**. Se bloquean loopback (`127/8`, `::1`), privadas RFC 1918, CGNAT `100.64/10`, link-local `169.254/16` (metadata cloud) y `fe80::/10`, ULA `fc00::/7`, `0.0.0.0/8`, `::`, multicast, broadcast, documentación y benchmark, y Teredo. Las formas IPv6 que embeben una IPv4 (`::ffff:a.b.c.d`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) se evalúan por esa IPv4.

```mermaid
flowchart LR
  A[URL] --> B{host en allowlist?}
  B -- no --> X1[HOST_NOT_ALLOWED]
  B -- sí --> C{localhost, *.internal o IP literal no pública?}
  C -- sí --> X2[DESTINATION_NOT_ALLOWED]
  C -- no --> D[lookup: resolver y validar todas las IP]
  D -- alguna no pública --> X2
  D -- todas públicas --> E[conectar a esa IP, SNI y Host de la URL]
```

**Anti DNS-rebinding.** El `lookup` del socket es el que valida y el que entrega la IP: el socket se conecta exactamente a una dirección ya aprobada, sin una segunda resolución entre la validación y la conexión. Las redirecciones siguen prohibidas.

**Qué ve el admin.** Al crear o editar un webhook (y fuentes LDAP/OIDC, proveedores SMTP/Infobip) una URL con IP literal no pública, `localhost`, `*.internal` o `metadata.google.internal` da `422` con la razón `url` (o `config.<campo>`, `SETTING_INVALID:<campo>`). En la entrega, el fallo es `DESTINATION_NOT_ALLOWED` en `lastError`; **nunca** se informa la IP resuelta. LDAP no permite fijar el `lookup`: se resuelve y valida justo antes de conectar (queda una ventana mínima; contiene la NetworkPolicy de egress).

**Excepción para redes propias.** `OUTBOUND_ALLOW_PRIVATE_CIDRS` (lista de CIDR, vacía por defecto) habilita un LDAP, relay SMTP o IdP interno:

```bash
OUTBOUND_ALLOWED_HOSTS=ldap.corp.example.com:636,idp.example.org
OUTBOUND_ALLOW_PRIVATE_CIDRS=10.20.0.0/16
```

Usá el rango más chico posible; el servidor arranca con una advertencia si no está vacía. Nunca incluyas `169.254.0.0/16`. Los tests e2e habilitan el loopback con esta misma variable.

**Fuera de este control.** El SMTP del operador (variables `SMTP_*`) y Redis/PostgreSQL son configuración del operador, no de un admin de tenant; los protege la NetworkPolicy de egress.

## 12.13 Contrato de lectura `guardian_api` y el rol `guardian_reader`

La migración `20270107000200_guardian_api_views` (oleada 22) crea un esquema de **solo lectura** con vistas versionadas (`users_v1`, `tenants_v1`, `memberships_v1`, `roles_v1`, `user_roles_v1`, `clients_v1`, `resources_v1`) para que otro sistema **de la misma base** consulte sin leer las tablas internas. El contrato y las reglas para el integrador están en [15.3](15-extender-guardian.md); acá, la operación.

**Qué crea la migración** (idempotente; se puede volver a correr):

- el esquema `guardian_api` (si esa base ya tiene **otra** instalación de guardian en otro esquema, solo ocurre en pruebas, esta usa `guardian_api_<esquema>`; el comentario del esquema `guardian-api-contract:<esquema>` dice a cuál pertenece);
- las vistas, con `security_barrier`; se ejecutan con los permisos de **quien las creó** (el usuario de migración), así que quien las lee **no necesita ni recibe** ningún permiso sobre las tablas;
- el rol **`guardian_reader`**, `NOLOGIN`, con `USAGE` sobre el esquema y `SELECT` solo sobre las vistas. `PUBLIC` no tiene acceso al esquema.

**Si el usuario de migración no puede crear roles** (hospedaje administrado), la migración **no falla**: avisa (`WARNING: guardian_reader no se creó`) y sigue. Un administrador de la base hace el paso a mano, una sola vez:

```sql
CREATE ROLE guardian_reader NOLOGIN NOINHERIT;
GRANT USAGE ON SCHEMA guardian_api TO guardian_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA guardian_api TO guardian_reader;
```

**Cómo darle acceso a tu sistema** (elegí una):

```sql
-- a) un usuario propio de solo lectura que hereda el rol
CREATE ROLE mi_app_lectura LOGIN PASSWORD 'EXAMPLE_CHANGE_ME' IN ROLE guardian_reader;
ALTER ROLE mi_app_lectura SET search_path = mi_app, guardian_api;
-- b) conceder el rol a un usuario que ya tenés
GRANT guardian_reader TO mi_app_usuario;
```

El usuario recibe **solo lectura de las vistas**: ni siquiera ve las tablas de guardian (`permission denied`). Usá una conexión distinta de la de guardian y, si podés, una réplica de lectura.

**Al actualizar guardian.** Cada migración que cambie una vista del contrato lo hará de forma **compatible** (columnas nuevas al final; ninguna se quita ni cambia de tipo dentro de `v1`). Un cambio incompatible sale como `*_v2` junto a la `v1`. La prueba de integración `guardian-api.int-spec.ts` fija las columnas de cada vista: cambiarlas rompe la CI.

**Datos personales.** `attributes` incluye los campos marcados `pii`; quien lee las vistas ve el dato **sin enmascarar** (el enmascarado es de la auditoría de datos y del CSV). Tratá tu copia con la misma regla y no concedas `guardian_reader` de más.

**Verificación rápida:**

```sql
SET ROLE guardian_reader;
SELECT count(*) FROM guardian_api.users_v1;       -- funciona
SELECT count(*) FROM "user";                      -- ERROR: permission denied
RESET ROLE;
```

## Recorrido de QA con Playwright (demo local)

`node/e2e/walkthrough/` es un proyecto Playwright **aparte de los e2e del pipeline** (no corre en el CI): recorre contra una demo ya levantada (`http://localhost:3000`, UIs servidas por el auth-server) todas las pantallas y funciones de login-ui, Mi cuenta y admin-console, con capturas de página completa, y falla si encuentra errores de consola, respuestas HTTP >= 400 inesperadas, claves i18n sin traducir o scroll horizontal en móvil (390 px), tablet (768 px) y escritorio (1440 px).

```bash
pnpm --filter ./e2e exec playwright test -c walkthrough/playwright.config.ts
# un archivo: ... playwright test -c walkthrough/playwright.config.ts 05-webhooks
# o: pnpm --filter ./e2e walkthrough
```

| Archivo                           | Qué recorre                                                                                                                                      |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `01-login-ui`                     | Login es/en/pt, registro, recuperación, verificación de correo, términos, aviso de nombre, pantallas sueltas                                     |
| `02-account`                      | Mi cuenta con un usuario común: perfil, TOTP, step-up, contraseña, segundo factor en el login                                                    |
| `03-admin`                        | Barrido de TODAS las secciones del menú y las acciones principales de cada una                                                                   |
| `04-responsive`                   | Los 3 anchos en login-ui, Mi cuenta, secciones y pantallas de detalle de la consola                                                              |
| `05-webhooks`                     | Receptor local (127.0.0.1:4010) que valida la firma GRS-1: crear, entrega OK y fallida, reentregar, rotar el secreto, pausar, borrar y restaurar |
| `06-oauth-clients`                | Clientes web, SPA, nativo y M2M creados desde la consola: secreto de una vez, MFA, acceso, atestación, rotación, borrar y restaurar              |
| `07-consent-device`               | `authorize` real hasta el consentimiento y el code (permitir y denegar) y el device flow completo (aprobar y rechazar)                           |
| `08-roles-users`                  | Roles (permisos, MFA por rol), usuarios (rol, borrar, restaurar) y el enrolado de TOTP exigido por el rol en el login                            |
| `09-integraciones`                | Recursos y permisos (roles y clientes M2M), emisores de confianza, consumers, sources y API clients                                              |
| `10-reglas-captcha`               | Reglas de email (reglas, probar, alias, suspender, exportar), captcha (sitio, configuración con revisión y motivo) y política de login           |
| `11-gobierno`                     | Tenants (autoregistro, "operar sobre", suspender y reactivar), documentos legales, branding visto en login-ui, claves de firma                   |
| `12-aprobaciones`                 | Maker-checker con DOS administradores (qa.admin pide, qa.admin2 aprueba o rechaza; la autoaprobación se rechaza)                                 |
| `13-permisos`                     | carla.ruiz (rol de consulta) y gabriela.rios (sin rol): no ven secciones ni datos, la API responde 401/403/404 y nada de `acme`                  |
| `14-mi-cuenta`                    | Mi cuenta completa: nombre, idioma, TOTP, passkey (autenticador virtual), código por correo, recuperación, sesiones, contraseña                  |
| `15-exportaciones-mantenimiento`  | CSV de todas las pantallas que lo ofrecen (sin secretos) y mantenimiento (purga, master keys, cadena de auditoría)                               |
| `99-login-errores`, `999-resumen` | Errores de login (mensaje único anti-enumeración) y el cierre: falla si algún chequeo dejó hallazgos                                             |

La **matriz de cobertura** (pantalla × función, con el archivo que la cubre) vive junto a las capturas: `D:\guardian-qa\recorrido\MATRIZ.md`. Lo que depende de un arreglo reciente anota `pendiente-verificar-en-demo` (se ve en la salida de la corrida) en vez de fallar si la demo en ejecución es anterior: tras recompilar y reiniciar, la misma corrida lo verifica.

| Variable           | Para qué                                                                                             |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| `WALK_BASE_URL`    | Origen de la demo (por defecto `http://localhost:3000`)                                              |
| `WALK_DEMO_DIR`    | Carpeta con `.qa-admin-password`, `.demo-users-password`, `demo.env`, `server.log` y `ui/`           |
| `WALK_OUT_DIR`     | Capturas y `hallazgos.jsonl` (por defecto `D:\guardian-qa\recorrido\capturas`)                       |
| `WALK_RESULTS_DIR` | Artefactos de Playwright (por defecto `D:\guardian-qa\recorrido\test-results`)                       |
| `WALK_UI_BUILD=1`  | Sirve los assets de las UIs desde `node/apps/*/dist` sin reiniciar la demo (solo para el responsive) |
| `WALK_KEEP=1`      | No borra capturas ni hallazgos de la corrida anterior (encadenar corridas o correr un solo archivo)  |

**Requisitos de la demo.** `OUTBOUND_ALLOWED_HOSTS=127.0.0.1:4010` y `OUTBOUND_ALLOW_PRIVATE_CIDRS=127.0.0.0/8` (el receptor de webhooks vive dentro del test y se cierra al terminar); el tenant `demo` con los usuarios del seed de la demo (`ana.gomez`, `carla.ruiz`, `gabriela.rios`…) y el tenant `acme`. `support/qa-admin2.mjs` crea (idempotente) al segundo administrador `qa.admin2` y guarda su contraseña en `D:\guardian-qa\recorrido\.qa-admin2-password`; cada admin enrola TOTP la primera vez y guarda el secreto en `.qa-admin-totp.json` / `.qa-admin2-totp.json` (fuera del repo). Los datos de prueba llevan el prefijo `walk-` o `walk.` y se borran al final de cada recorrido; los datos semilla no se tocan. Nunca se usa `admin@example.com`.

Detalles que conviene saber: con el proveedor de notificaciones `console` de **antes** de este arreglo los códigos no se escribían en el log, así que `support/issue-token.mjs` emite el token de verificación o de reset como lo haría el servidor (HMAC con la master key de desarrollo) y lo inserta en la base de la demo; hoy `console` los escribe fuera de producción (ver [3](03-configuracion.md)) y `14-mi-cuenta` lee el código OTP del log. `support/demo-prepare.mjs` habilita el autoregistro del tenant `demo` (también se puede desde Tenants → editar). Los intentos de login fallidos suman al bloqueo por IP del servidor, por eso `99-login-errores.walk.ts` va último y hace pocos; no repetir la corrida en ráfaga.
