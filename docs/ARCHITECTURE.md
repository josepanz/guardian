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
```

- El **auth-server** ([`node/apps/auth-server`](../node/apps/auth-server/README.md)) es el único emisor de tokens y guarda el estado en PostgreSQL. Redis es opcional: sin él, el rate limit es por pod.
- Las **UIs** ([`login-ui`](../node/apps/login-ui/README.md) y [`admin-console`](../node/apps/admin-console/README.md)) se sirven bajo el mismo dominio que el auth-server (patrón BFF).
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

Toda clave simétrica sale de una master key versionada; cada clave sirve a un único propósito, tenant y versión ([`spec/GKD-1.md`](../spec/GKD-1.md)).

```mermaid
flowchart TD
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

La ROOT nunca se usa directamente. Los estados por versión (`active`, `verify-only`, `retired`) gobiernan la rotación; la ceremonia con SSS-1 está en [`OPERATIONS.md`](OPERATIONS.md).

## 7. Despliegue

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

- El perfil `core` levanta postgres, redis, mailpit, `migrate` y el auth-server; `full` suma las UIs.
- Las migraciones corren como job (`prisma migrate deploy`) y nunca en el arranque del server. Los CronJobs ejecutan `purge` y `master-keys-sync`.
- Los overlays `dev`, `qa` y `prod` fijan namespace (`guardian-<env>`), réplicas, recursos y los tags de imagen, que escribe el workflow `deploy.yml`. Los secretos vienen de un gestor externo; los `*.example.yaml` de `base/` son plantillas.
