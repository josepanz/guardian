# SECURITY-MODEL — guardian

Modelo de seguridad de guardian: principios, decisiones de diseño, cómo se autentica y autoriza cada actor, qué se verifica en CI y qué corrige este diseño respecto de implementaciones anteriores. Se lee junto con `docs/THREAT-MODEL.md` (amenazas por componente), `docs/ASVS-MAPPING.md` (requisito → archivo → test) y `docs/OPERATIONS.md` (operación y runbooks).

## 1. Principios

1. **No se inventan primitivas.** Los algoritmos propios (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1, GKB-1) son construcciones sobre HKDF/HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id. Están especificados en `spec/` y se prueban contra vectores compartidos por Node y Java.
2. **Fallo cerrado.** Ningún guard deja pasar ante configuración ausente. `open` y `shadow` se eligen de forma explícita y avisan al arrancar.
3. **Deny por defecto.** Cada ruta declara quién puede usarla (`@Public`, `@RequirePermissions`, `@ClientAuth` o `@SelfService`); una ruta sin declaración responde 403. Un test recorre todas las rutas.
4. **Genericidad.** Sin nombres de empresas ni hosts fijos; todo es configuración por tenant.
5. **Sin secretos en el cliente.** Ningún token pasa por JavaScript: las UIs usan sesión BFF con cookies HttpOnly.
6. **Evidencia.** Todo cambio de seguridad queda en una auditoría append-only con hash encadenado, que se puede verificar desde la consola.

## 2. Actores y cómo se autentican

| Actor                          | Mecanismo                                                                                                              | Audiencia / alcance                               |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- |
| Persona en login-ui            | Contraseña (Argon2id), passkey como primer factor (si el tenant lo habilita) o federación; segundo factor por política | Sesión y tokens del cliente OAuth                 |
| Persona en "Mi cuenta"         | Sesión BFF (cookie HttpOnly) con CSRF firmado y `Origin`                                                               | `selfApi` (`<issuer>/v1/me`): solo sobre sí misma |
| Administrador en admin-console | Sesión BFF; permisos RBAC/ABAC por tenant; step-up para operaciones sensibles                                          | `adminApi` (`<issuer>/v1/admin`)                  |
| Sistema (integrador, consumer) | `basic`, `api_key` (GAK-1), `client_credentials` o firma GRS-1                                                         | `clientApi` y scopes `dominio:acción`             |
| Operador de plataforma         | Permisos `master-keys:read` y `notification-providers:read` (no se entregan a los tenants nuevos)                      | Recursos globales, solo lectura                   |

### Sesión BFF

`/v1/bff/login` genera `state` y el verificador PKCE, los guarda en la cookie HttpOnly `__Host-gdn_bff` (10 minutos, `SameSite=Lax` porque el callback llega de otro sitio) y redirige a `/oauth2/authorize`. `/v1/bff/callback` exige que el `state` coincida (tiempo constante), canjea el código en el servidor y entrega los tokens solo como cookies: `__Host-gdn_at` (`Strict`) y `__Secure-gdn_rt` (`Path=/oauth2/token`). Las UIs usan `GuardianHttp` de `@josepanz/guardian-react` con `storage: null`; el CSRF se pide a `/v1/session/csrf` (también con el access token vencido, para poder renovarlo) y la renovación va al endpoint de token con el refresh de la cookie.

Un cliente solo puede usar el BFF si es público, tiene `cookieSession`, `authorization_code` y un `redirect_uri` registrado con path `/v1/bff/callback` en el host de la petición. El seed crea `guardian-console` y `guardian-account`.

### Autoservicio y step-up

Las rutas `/v1/me/*` actúan siempre sobre el sujeto del token. Agregar o quitar un factor, regenerar los códigos de recuperación y cambiar la contraseña exigen autenticación reciente (10 y 5 minutos respectivamente) y, si el usuario ya tiene un factor usable, `acr` de MFA. Si no alcanza, el servidor responde 401 con `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values=…, max_age=…` (RFC 9470) y la UI reautentica con esos valores. La política `required` impide quitar el último factor usable.

### MFA federado

Cada fuente `oidc_federation` declara `federatedMfaPolicy`:

- `require_local_mfa` (default): rige la política MFA del tenant; el `amr` del IdP no se copia a la sesión.
- `trust_idp_amr`: si el IdP declara `mfa`, `hwk` u `otp`, la sesión lleva `fed`, esos valores de una lista cerrada y `mfa`; si no, rige la política local.

### Passkey como primer factor

Con `settings.auth.passkeyLogin` el login puede hacerse sin contraseña con una credencial descubrible: challenge de un solo uso, verificación de usuario obligatoria y contador que solo avanza. La sesión lleva `amr` `hwk` + `mfa` (acr 3).

## 3. Autorización

- Permisos `recurso:acción` con comodín `recurso:*`, por tenant, desde roles (con vencimiento) y asignaciones directas con condiciones ABAC (`tenantId`, `ownerId`, `ipRange`).
- "No existe" y "no es tuyo" responden 404 (anti-BOLA).
- Roles privilegiados, creación de tenants y cambios de política pasan por maker-checker (opcional) o step-up.
- La consola solo oculta lo que no se puede usar; el servidor siempre decide.

## 4. Lo que corrige respecto del diseño anterior

| Defecto encontrado en la auditoría                                                                                  | Corrección en guardian                                                                                             |
| ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| HKDF con salt vacío; la master key usada a la vez como clave AES y como IKM                                         | GKD-1: salt de dominio, propósitos separados y la ROOT nunca se usa directo                                        |
| Derivación sin tenant, cliente ni versión                                                                           | Ruta jerárquica `tenant/client/gen` con delegación de subárbol                                                     |
| Concatenaciones ambiguas con `\|`                                                                                   | Codificación LP en todo `info`/mensaje                                                                             |
| Key revocada aceptada hasta 900 + 300 s                                                                             | Revocación con push SSE y caché de 60 s sin stale para revocadas                                                   |
| Carrera en la detección de reuso del refresh token                                                                  | `updateMany` condicional atómico                                                                                   |
| Endpoints de admin protegidos solo con JWT (BFLA) y revocación de sesiones ajenas (BOLA)                            | Permiso obligatorio en cada ruta, verificado por test e2e; 404 para lo ajeno                                       |
| CORS que refleja el origen con credenciales; sin CSRF                                                               | Allowlist, double-submit firmado y chequeo de Origin                                                               |
| Sin rate limit en login, token y reset                                                                              | Rate limit en todos los endpoints de autenticación                                                                 |
| Captcha: confía en `X-Forwarded-For`, falla abierto sin secreto, `frame-ancestors *`, nivel visual sin verificación | Proxies de confianza, fallo cerrado, frame-ancestors por sitio y todo tipo de desafío con verificación en servidor |
| AES-GCM sin keyId ni AAD                                                                                            | GEE-1 con versión y AAD con contexto y recordId                                                                    |
| Tokens en `localStorage` en la SPA                                                                                  | Cookies BFF o memoria; el refresh nunca va a JS                                                                    |
| Kill-switches de seguridad por variable de entorno sin aviso                                                        | Se permiten, pero con warning al arrancar y métrica                                                                |

### Auditoría de datos

La configuración (tenants, usuarios, roles, fuentes, clientes, credenciales...) se audita en la base con un trigger, de modo que ninguna ruta de escritura la esquive. Cada versión de un registro encadena su firma con la anterior (`sha256`, sin pimienta fija en SQL); el log completo lleva una cadena global y su cabeza se ancla periódicamente en la cadena `audit_event`, sellada con HMAC de clave derivada de la master key. El log es append-only, sin secretos (redacción por tabla y por convención de nombre) y se recorta solo por retención. Detalle operativo en `docs/OPERATIONS.md` §7b.

### Master key en base: jerarquía KEK → ROOT → claves derivadas

Con `MASTER_KEY_PROVIDER=db` las ROOT de GKD-1 viven en la base, **cifradas** (cifrado de sobre) con una KEK que nunca está en ella. Es lo único que se agrega: las claves derivadas siguen saliendo de GKD-1 sin cambios y no hay primitivas nuevas (AES-256-GCM y HKDF).

```mermaid
flowchart TD
  subgraph fuera["Fuera de la base (despliegue)"]
    KEK["KEK vN (32 bytes)<br/>archivo montado, variable solo en desarrollo o HSM"]
  end
  subgraph base["PostgreSQL: master_key_version"]
    WR["wrapped_root = iv ‖ AES-256-GCM(KEK, ROOT_v, AAD = guardian:root:v)<br/>kcv, kek_version, estado"]
  end
  subgraph memoria["Memoria del servidor"]
    ROOT["ROOT_v (32 bytes, CSPRNG)"]
    PRK["PRK_v = HKDF-Extract(SHA-256(guardian/gkd/1), ROOT_v)"]
    K["K(propósito, v) = HKDF-Expand(PRK_v, ...)"]
    SK["claves por tenant, cliente y generación"]
  end
  KEK -- "descifra al arrancar y verifica el KCV" --> WR
  WR --> ROOT --> PRK --> K --> SK
  SK --> USO["GEE-1, GKB-1, GAK-1, GCT-1, audit-chain, sesiones..."]
```

- **Por qué la KEK no va en la base.** Quien lee la base (una réplica, un backup, una inyección SQL, un administrador de la base) ve solo la ROOT cifrada; sin la KEK es inútil. Poner la KEK al lado de lo que protege dejaría el sobre sin efecto. La KEK llega por otro canal (archivo montado desde el gestor de secretos; `GUARDIAN_KEK_V<n>` solo fuera de producción salvo el kill-switch, con warning; PKCS#11 está declarado sin implementar) y se puede rotar sin tocar las ROOT (`guardian-kek-rewrap`).
- **Qué liga el sobre.** El AAD `guardian:root:v<n>` impide mover una ROOT cifrada a otra versión. Cada fila guarda además el KCV de la ROOT y la versión de KEK usada. Al arrancar se descifra y se recalcula el KCV: si la KEK no descifra o el KCV no coincide, **el arranque falla cerrado**. `wrapped_root` está redactada de `data_audit_log` (por convención de nombre y por tabla) y ninguna respuesta de la API devuelve material.
- **Bootstrap.** Con la base vacía solo se crea la v1 si `GUARDIAN_MASTER_KEY_BOOTSTRAP=true`; si no, falla. Con filas de otro provider (sin ROOT envuelta) tampoco se inicializa: hay que importarlas (`guardian-master-key-import`, ver `docs/MIGRATION-MASTER-KEY-DB.md`).
- **Ciclo de vida desde la API** (siempre maker-checker, aunque el tenant no lo tenga activo, y step-up MFA al pedir y al aprobar; quien pide no aprueba): `POST /v1/admin/master-keys` crea una versión `pending` que pasa a `active` al aprobarse (la anterior queda `verify-only`); `POST /v1/admin/master-keys/:version/retire` re-cifra todo lo cifrado con esa versión (secretos de fuentes de identidad, factores MFA, secretos de captcha, claves privadas de firma y secretos de proveedores de notificación) y la pasa a `retired` solo si no queda nada atado a ella; `POST /v1/admin/master-keys/verify` recalcula los KCV con la KEK. Todo queda en `audit_event` (`MASTER_KEY_ROTATED`, `MASTER_KEY_RETIRED`, `MASTER_KEY_VERIFIED`) y en `data_audit_log`.
- **Qué no se puede re-cifrar.** Los hashes y MAC atados a una versión (secretos de cliente, API credentials, sitios de captcha, y los tokens y sesiones vivos) no se pueden pasar a otra versión sin el valor original. Mientras existan vivos, la versión no se retira (422 con el recuento por tabla). Las ROOT de versiones retiradas siguen envueltas en la base hasta que se decida destruirlas.
- **La auditoría sobrevive al retiro (escrow de verificación).** Los eventos de `audit_event` sellados con la versión N, y los anclajes de `data_audit_log` (que viven en esa misma cadena), se verifican con una clave derivada de N. Al retirar N con el provider `db`, en la misma transacción se deriva con GKD-1 **solo** `K("audit-chain", N)` (nunca la ROOT) y se guarda en `master_key_audit_escrow(version, purpose, wrapped_key, kek_version, kcv)`, envuelta con la KEK (AES-256-GCM, AAD `gkesc1 ‖ LP(versión) ‖ LP(propósito)`) y con columnas estándar; `wrapped_key` está redactada del log de datos. El verificador usa el anillo si la versión está viva y, si no, el escrow, y solo para `validate` de `audit-chain`: esa clave no emite, no deriva otros propósitos ni descifra nada. `guardian-kek-rewrap` re-envuelve el escrow en la misma transacción que las ROOT. Un escrow que no abre con la KEK o con KCV distinto impide el arranque (fallo cerrado).
- **Con `env`/`file` no hay escrow.** Una versión marcada `retired` deja de verificar lo sellado con ella (`VERSION_RETIRED`). Si hace falta conservar la verificación hay que mantenerla `verify-only` (o migrar a `db` antes de retirarla).

### Otras decisiones de la 1.1

- **Device grant (RFC 8628):** habilitado por cliente; `device_code` y `user_code` solo como HMAC, un único canje atómico, límite por IP con bloqueo progresivo y consentimiento siempre obligatorio. Ver [`ARCHITECTURE.md`](ARCHITECTURE.md) (sección 8).
- **Perfiles de firma `classic`, `hybrid` y `pq`:** por tenant y cliente; el perfil lo fija el verificador y falla cerrado (`spec/PQ-PROFILES.md`).
- **Mapeo de atributos a roles y claims:** nunca asigna roles privilegiados ni de sistema; los claims salen de `GUARDIAN_MAPPED_CLAIMS_ALLOWED` y se resincronizan en cada login.
- **Borrado lógico:** las entidades de configuración se marcan con `deleted_at` y se restauran; los índices únicos son parciales.
- **Branding, CSP y `custom.css`:** el branding por API se valida y se aplica por CSSOM; la CSP se arma por entorno con orígenes exactos y el `custom.css` lo monta el operador del despliegue.
- **Proveedores de notificación en base:** secretos en GKB-1, de solo escritura y re-cifrados al retirar una versión de master key.
- **Seed:** `guardian-seed` crea el tenant de plataforma y el primer administrador sin contraseña por defecto y exige confirmación en producción.

## 5. Verificación continua

- **Tests por capa:** unitarios y de vectores (`core`), e2e sin base (`auth-server`, con el fake de Prisma), integración contra PostgreSQL y Redis reales (job `integration`), UIs con jsdom y Playwright sobre la pila real (login, Mi cuenta, passkey con autenticador virtual, consola).
- **Anti-BFLA y anti-BOLA:** `route-permissions.e2e-spec.ts` recorre todas las rutas registradas: sin identidad 401, sin permiso 403, tenant ajeno 404; las rutas de autoservicio exigen la audiencia propia y no tienen parámetros de usuario.
- **Guardas estáticas:** las UIs prohíben almacenamiento del navegador, cookies desde JS, HTML inyectado, `eval`, `console` y estilos en línea.
- **Cobertura con umbral** (statements/branches/functions/lines, valores alcanzados menos un margen; no se bajan):

  | Paquete          | Umbral      | Alcanzado    |
  | ---------------- | ----------- | ------------ |
  | `core`           | 90/90/90/90 | 96/93/97/98  |
  | `auth-server`    | 80/70/80/80 | 91/82/95/94  |
  | `login-ui`       | 85/75/90/90 | 89/80/97/93  |
  | `admin-console`  | 90/78/90/93 | 94/81/93/96  |
  | `client`         | 90/88/75/95 | 95/93/79/100 |
  | `express`        | 85/60/90/85 | 92/65/96/92  |
  | `nestjs`         | 90/80/95/92 | 96/86/100/98 |
  | `react`          | 85/85/78/90 | 90/91/83/96  |
  | `captcha-widget` | 55/50/50/55 | 57/56/57/59  |

  `captcha-widget` tiene la cobertura más baja: su widget y su iframe se ejercitan sobre todo con Playwright (`captcha-widget.spec.ts`), que no cuenta en este número.

- **Seguridad de la cadena de suministro:** CodeQL, Semgrep, gitleaks (con la regla del prefijo GAK-1), `pnpm audit`, OWASP Dependency-Check, Trivy, SBOM CycloneDX y firma cosign. El job `trivy` falla hoy por HIGH en la base distroless; es una decisión pendiente del dueño.

## 5.1 Riesgos aceptados tras el pentest manual (2026-12-22)

Decisiones explícitas del dueño; el detalle y las mediciones están en [`security/pentest/RESULTADOS-2026-12-22.md`](security/pentest/RESULTADOS-2026-12-22.md) (O-1 y O-5).

- **Diferencia de 2–5 ms en el login entre cuenta existente e inexistente (O-1).** Con Argon2id mide ≈ 8 % (~25–55 ms). No se distingue por mensaje, código, cuerpo ni cabeceras. Igualarla exigiría escribir el contador de fallos también para cuentas inexistentes (una escritura a la base por intento anónimo). Mitigan el hash señuelo del mismo costo, el límite de 10 intentos por minuto por IP con bloqueo progresivo, la escalada del captcha y el jitter de la red. La enumeración por tiempo que sí era explotable (recuperación y registro) se corrigió (H-03).
- **Bloqueo progresivo por cuenta desde cualquier IP (O-5).** Un tercero puede bloquear temporalmente una cuenta con 5 intentos fallidos. Es el compromiso de la política: sin él, la fuerza bruta distribuida contra una cuenta no tendría freno. El bloqueo es corto y progresivo (30 s con tope de 1 h por defecto, ajustable por entorno y por tenant), el atacante lo sostiene solo a 10 intentos por minuto por IP, la recuperación de contraseña lo levanta, y cada fallo se audita y el bloqueo emite `user.locked` por webhook.

## 6. Qué no hace guardian

- No protege contra un navegador o dispositivo comprometido.
- No implementa funciones de pago ni HSM (PKCS#11, tanto para la ROOT como para la KEK, es roadmap por decisión del dueño): con `MASTER_KEY_PROVIDER=pkcs11` el auth-server **no arranca** y dice por qué; las librerías conservan `Pkcs11MasterKeyProvider` como contrato declarado que lanza `NotImplemented`.
- La consola no muestra material de clave. Con los providers `env`/`file` la rotación es una ceremonia fuera de línea; con `db` se rota y retira por la API con maker-checker (`docs/OPERATIONS.md`).
