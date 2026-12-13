# Arquitectura

Vista de conjunto de guardian: componentes, el pipeline de adapters, los flujos OAuth 2.1 principales, la jerarquía de claves y el despliegue. Es un mapa; las reglas normativas están en [`spec/`](../spec/README.md), las amenazas en [`THREAT-MODEL.md`](THREAT-MODEL.md), los controles en [`SECURITY-MODEL.md`](SECURITY-MODEL.md) y [`ASVS-MAPPING.md`](ASVS-MAPPING.md), y la operación en [`OPERATIONS.md`](OPERATIONS.md).

## 1. Componentes

```mermaid
flowchart LR
  subgraph Navegador
    SPA["SPA con guardian-react"]
    LUI["login-ui"]
    ADM["admin-console"]
  end
  subgraph Servicios_del_integrador["Servicios del integrador"]
    NODE["API Node (guardian-nestjs o guardian-express)"]
    JAVA["API Java (starters o filtros servlet)"]
    CLI["Backend con guardian-client"]
  end
  AS["auth-server (NestJS)"]
  PG[("PostgreSQL")]
  RD[("Redis (opcional)")]
  EXT["IdP OIDC, LDAP, verificador remoto"]
  NOTIF["Email y SMS (SMTP, SES, SendGrid, Twilio, Infobip, SNS)"]
  SEC["Secretos montados: KEK y ROOT (provider file)"]

  SPA -->|cookies HttpOnly| AS
  LUI --> AS
  ADM --> AS
  NODE -->|JWKS y verificacion remota| AS
  JAVA -->|JWKS y verificacion remota| AS
  CLI -->|client_credentials| AS
  CLI -->|Bearer, API key o GRS-1| NODE
  CLI -->|Bearer, API key o GRS-1| JAVA
  AS --> PG
  AS -.-> RD
  AS --> EXT
  AS --> NOTIF
  SEC -.->|archivo montado| AS
  CRON["CronJobs: purga, anclaje de auditoria, master-keys-sync"] --> PG
```

- El **auth-server** ([`node/apps/auth-server`](../node/apps/auth-server/README.md)) es el único emisor de tokens y guarda el estado en PostgreSQL. Redis es opcional: sin él, el rate limit es por pod.
- Las **UIs** ([`login-ui`](../node/apps/login-ui/README.md) y [`admin-console`](../node/apps/admin-console/README.md)) se sirven bajo el mismo dominio que el auth-server (patrón BFF).
- La configuración operativa (política de login, proveedores de notificación, branding, clientes OAuth, emisores de confianza, webhooks, claves de firma, master keys) vive en la base y se administra por API y consola; rige **base de datos → entorno → default**, con caché de 30 s y variables de entorno `GUARDIAN_*` para lo que solo se define al desplegar ([guía, 3.2 y 3.14](guide/03-configuracion.md)).
- Las **librerías** verifican credenciales localmente (JWT contra el JWKS) o preguntan al auth-server (API keys GAK-1, verificación remota). Node y Java producen los mismos bytes, validados con los vectores de `spec/`.

## 2. Pipeline de adapters

Todos los adapters (NestJS, Express, filtro servlet y starters Spring) comparten el mismo pipeline del core. Agregar un tipo de credencial es registrar otra definición.

```mermaid
flowchart LR
  REQ["Request"] --> EXT["CredentialExtractor"]
  EXT -->|credencial cruda| VER["CredentialVerifier"]
  VER -->|verificada| RES["PrincipalResolver"]
  RES -->|Principal| GG["GuardianGuard"]
  GG -->|permisos, scopes, acr| OK["Handler"]
  EXT -->|sin credencial| DENY["401 o 403"]
  VER -->|rechazo| DENY
  GG -->|politica no cumplida| DENY
```

- `CredentialExtractor` lee la credencial del request (Bearer, API key, Basic, firma GRS-1) o devuelve nada.
- `CredentialVerifier` lanza ante cualquier rechazo; nunca devuelve "inválido" como valor.
- `PrincipalResolver` arma el `Principal` (sujeto, tenant, cliente, scopes, permisos, `acr`).
- `GuardianGuard` (en NestJS; middlewares por ruta en Express; filtro en servlet) evalúa la política. Fallo cerrado: un pipeline sin credenciales configuradas no arranca y el guard de NestJS es global, así que toda ruta declara `@Public()` o una exigencia.

## 3. `authorization_code` con PKCE vía BFF

La SPA no maneja tokens: el BFF del auth-server hace el canje y deja cookies HttpOnly.

```mermaid
sequenceDiagram
  participant B as Navegador
  participant AS as auth-server
  participant UI as login-ui
  B->>AS: GET /v1/bff/login
  AS-->>B: 302 a /oauth2/authorize y Set-Cookie __Host-gdn_bff (state y verifier PKCE)
  B->>AS: GET /oauth2/authorize (code_challenge S256)
  AS-->>B: 302 a login-ui con la interaccion
  B->>UI: login, MFA y consentimiento
  UI->>AS: POST /v1/interactions/:id/login
  AS-->>B: 302 a /v1/bff/callback con code y state
  B->>AS: GET /v1/bff/callback (cookie __Host-gdn_bff)
  AS->>AS: valida state, canjea el code con el verifier
  AS-->>B: Set-Cookie __Host-gdn_at y __Secure-gdn_rt, 302 a la app
  B->>AS: peticiones con cookies y token CSRF (GET /v1/session/csrf)
```

## 4. Refresh con detección de reuso

El refresh token rota en cada uso y pertenece a una familia. Si un token ya usado se presenta de nuevo se asume robo y se revoca la familia entera ([`spec/TOKENS.md`](../spec/TOKENS.md)).

```mermaid
sequenceDiagram
  participant C as Cliente
  participant AS as auth-server
  participant DB as PostgreSQL
  C->>AS: POST /oauth2/token (refresh_token R1)
  AS->>DB: UPDATE usedAt WHERE hash=R1 AND usedAt IS NULL
  DB-->>AS: 1 fila
  AS-->>C: access token nuevo y refresh R2
  C->>AS: POST /oauth2/token (R1 otra vez)
  AS->>DB: UPDATE usedAt WHERE hash=R1 AND usedAt IS NULL
  DB-->>AS: 0 filas
  AS->>DB: revoca la familia
  AS-->>C: error (REUSE_DETECTED hacia adentro, generico hacia afuera)
```

## 5. `client_credentials` y token exchange

```mermaid
sequenceDiagram
  participant S as Servicio con guardian-client
  participant AS as auth-server
  participant API as API protegida
  S->>AS: POST /oauth2/token grant_type=client_credentials (Basic o private_key_jwt)
  AS-->>S: access token (aud del cliente)
  S->>API: Authorization Bearer
  API->>API: JWT contra el JWKS (/.well-known/jwks.json)
  S->>AS: POST /oauth2/token grant_type=token-exchange (subject_token de un emisor confiable)
  AS-->>S: access token propio de guardian
```

`guardian-client` cachea el token y lo renueva antes de vencer con single-flight. Alternativas sin token: API key GAK-1 (`POST /v1/credentials/verify` del auth-server) y firma GRS-1 de cada request.

## 6. Jerarquía de claves GKD-1

Toda clave simétrica sale de una master key versionada; cada clave sirve a un único propósito, tenant y versión ([`spec/GKD-1.md`](../spec/GKD-1.md)). Con el provider `db` las ROOT viven en la base cifradas con una **KEK** que llega por otro canal (archivo montado, `GUARDIAN_KEK_FILES`); con `env` y `file` la ROOT se carga directamente.

```mermaid
flowchart TD
  KEK["KEK v (archivo montado, nunca en la base)"] -->|"AES-256-GCM, AAD guardian:root:v n, KCV"| WR[("master_key_version: ROOT envuelta")]
  WR -->|"descifra al arrancar; si falla el KCV, el arranque falla"| ROOT
  ROOT["ROOT v (master key, 32 bytes o mas)"] -->|HKDF-Extract con salt de dominio| PRK["PRK v"]
  PRK -->|"Expand: purpose"| K["K(purpose, v)"]
  K --> P1["kek (GEE-1)"]
  K --> P2["apikey y apikey-lookup (GAK-1)"]
  K --> P3["refresh, csrf, session"]
  K --> P4["captcha, otp, webhook, audit-chain"]
  K -->|"child: tenant:..."| T["SK tenant"]
  T -->|"child: client:..."| CL["SK cliente"]
  CL -->|"child: generation:..."| G["SK por generacion"]
```

La ROOT nunca se usa directamente. Los estados por versión (`pending`, `active`, `verify-only`, `retired`) gobiernan la rotación. Con `db` se rota y retira por API con maker-checker y step-up (re-cifrado de lo atado a la versión antes de `retired`), y la KEK se rota con `guardian-kek-rewrap` en una sola transacción. Al retirar una versión se deposita en `master_key_audit_escrow` solo `K("audit-chain", v)`, envuelta con la KEK, para que la auditoría siga verificándose sin conservar la ROOT:

```mermaid
flowchart LR
  RET["retiro de la version v (aprobado)"] --> RE["job de re-cifrado: secretos de fuentes, MFA, captcha, claves de firma, proveedores"]
  RE --> ESC[("master_key_audit_escrow: K audit-chain v envuelta con la KEK")]
  ESC --> VER["verificador de auditoria: usa el anillo si la version vive, el escrow si no"]
  KEK2["KEK nueva"] -->|"kek-rewrap, todo o nada"| ESC
```

Con `env` y `file` no hay escrow: una versión `retired` deja de verificar lo que selló. La ceremonia con SSS-1 y la rotación están en [`OPERATIONS.md`](OPERATIONS.md) y en [`MIGRATION-MASTER-KEY-DB.md`](MIGRATION-MASTER-KEY-DB.md).

## 7. Auditoría de eventos y de datos

Dos registros append-only complementarios; el detalle normativo de la cadena está en [`spec/AUDIT-CHAIN.md`](../spec/AUDIT-CHAIN.md).

```mermaid
sequenceDiagram
  participant OP as Operacion
  participant AS as auth-server
  participant DB as PostgreSQL
  participant J as Job de anclaje
  OP->>AS: accion de seguridad o cambio de configuracion
  AS->>DB: audit_event: code de AUDIT_CODES, detalle tipado y trace_id, MAC encadenado por ambito (canon ac2)
  AS->>DB: transaccion con set_config guardian.actor, motivo y trace
  DB->>DB: trigger fn_guardian_data_audit escribe data_audit_log con diff sin secretos y cadena propia
  J->>DB: cada GUARDIAN_DATA_AUDIT_ANCHOR_INTERVAL_SECONDS escribe la cabeza como data_audit.anchor en la cadena de eventos
  OP->>AS: POST /v1/admin/platform/data-audit/verify
  AS-->>OP: ok y cabeza, o el primer punto de ruptura
```

- `audit_event` usa un catálogo cerrado (`AUDIT_CODES`) y la canonicalización `ac2`; los eventos `ac1` previos verifican igual. Un trigger impide `UPDATE` y `DELETE`.
- `data_audit_log` lo escribe un trigger de base en toda tabla con `change_signature`, así que cubre también lo que no pasa por la API. La cadena por registro se verifica sin clave; el **anclaje** en `audit_event` (sellado con una clave derivada de la master key) impide rehacerla entera con solo acceso de escritura a la base.
- Solo la purga (rol de sesión `guardian.purge`) borra un prefijo contiguo, pasados `GUARDIAN_DATA_AUDIT_RETENTION_DAYS`.
- El borrado de entidades es **lógico** (`deleted_at`, índices únicos parciales), con `PATCH status` y `restore` donde corresponde; el trigger registra también los borrados físicos de tablas de vínculo.

## 8. Device authorization grant (RFC 8628)

```mermaid
sequenceDiagram
  participant D as Dispositivo
  participant AS as auth-server
  actor U as Persona
  participant UI as login-ui (/device)
  D->>AS: POST /oauth2/device_authorization
  AS-->>D: device_code, user_code, verification_uri, interval (solo HMAC guardados)
  loop cada interval
    D->>AS: POST /oauth2/token (device_code)
    AS-->>D: authorization_pending o slow_down
  end
  U->>UI: ingresa el user_code
  UI->>AS: POST /v1/device/verify (limite por IP, un solo consumo)
  AS-->>UI: interaccion de login, MFA y consentimiento obligatorio
  AS->>AS: aprueba o deniega con la sesion de la persona
  D->>AS: POST /oauth2/token (canje atomico, un solo uso)
  AS-->>D: access token segun el perfil de firma del cliente
```

El grant se habilita por cliente. Los perfiles de firma `classic`, `hybrid` y `pq` se fijan por tenant y por cliente (el cliente gana); las claves ML-DSA-65 forman una segunda familia de claves de firma con rotación en dos tiempos, publicada en la JWKS como `AKP` ([`spec/PQ-PROFILES.md`](../spec/PQ-PROFILES.md)).

## 9. Identidad externa: mapeo a roles y claims

```mermaid
flowchart LR
  SRC["OIDC, LDAP, verificador remoto o emisor de confianza"] --> RES["resolvedor de usuarios (vinculo o JIT)"]
  RES --> MAP["reglas map (RE2) sobre los atributos del login"]
  MAP -->|"user_role con assigned_by map:fuente, sin roles privilegiados"| DB[("PostgreSQL")]
  MAP -->|"user.mapped_claims"| ALW["allowlist GUARDIAN_MAPPED_CLAIMS_ALLOWED"]
  ALW --> TOK["claims en el token (reservados rechazados)"]
```

## 10. Branding, CSP y `custom.css`

```mermaid
flowchart TD
  API["Branding por API: tokens, screens.pantalla y textos (validados)"] --> UI["login-ui y admin-console aplican por CSSOM"]
  CSS["/theme/custom.css montado (CSS del operador)"] --> UI
  CSP["CSP armada al arrancar el contenedor desde GUARDIAN_CSP_*"] -. limita .-> UI
  FO["GUARDIAN_BRANDING_FONT_ORIGINS en el auth-server"] -. valida fontCssUrl .-> API
```

El branding por API se valida (contraste AA, https, allowlist de orígenes) y puede llevar overrides por pantalla; el `custom.css` no se valida y queda acotado por la CSP, que ninguna capa puede relajar con `unsafe-inline`. Un `GUARDIAN_CSP_*` inválido hace fallar el arranque de la imagen. Ver [`THEMING.md`](THEMING.md).

## 11. Despliegue

```mermaid
flowchart TB
  subgraph Compose["docker compose (perfiles core y full)"]
    cpg[("postgres")]
    crd[("redis")]
    cml["mailpit"]
    cmg["migrate (one-shot)"]
    cas["auth-server :3000"]
    clu["login-ui :5174"]
    cad["admin-console :5175"]
    cmg --> cpg
    cas --> cpg
    cas --> crd
    cas --> cml
    clu --> cas
    cad --> cas
  end
  subgraph K8s["kustomize (deploy/k8s)"]
    base["base: auth-server, ui, migrate-job, cronjobs, hpa, pdb, networkpolicy"]
    dev["overlay dev"] --> base
    qa["overlay qa"] --> base
    prod["overlay prod"] --> base
  end
```

- El Job opcional `components/seed` ejecuta `guardian-seed` (tenant de plataforma y primer administrador, con `GUARDIAN_SEED_CONFIRM` obligatorio en producción).
- El perfil `core` levanta postgres, redis, mailpit, `migrate` y el auth-server; `full` suma las UIs.
- Las migraciones corren como job (`prisma migrate deploy`) y nunca en el arranque del server. Los CronJobs ejecutan `purge` y `master-keys-sync`.
- Los overlays `dev`, `qa` y `prod` fijan namespace (`guardian-<env>`), réplicas, recursos y los tags de imagen, que escribe el workflow `deploy.yml`. Los secretos vienen de un gestor externo; los `*.example.yaml` de `base/` son plantillas.
