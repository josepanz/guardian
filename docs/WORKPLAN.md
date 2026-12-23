# WORKPLAN — guardian

> Plan autocontenido. Quien ejecuta arranca en frío: **no necesita ni debe leer ningún otro repo de `C:\workspace`**. Todo el diseño está acá.
> Una oleada = una sesión nueva (chat nuevo + `/model sonnet`) = un checkpoint. Al terminar cada oleada: DoD verde → commit(s) → marcar la casilla en §9 → **parar y reportar**.

---

## 0. Qué es guardian

Toolkit de seguridad genérico y multi-lenguaje, en un único monorepo:

1. **auth-server** (Node/NestJS): servidor de autorización OAuth 2.1 / OIDC que emite tokens firmados para cualquier fuente de usuarios. Las fuentes pueden ser internas (la propia DB) o externas y negociadas: IdP OIDC, LDAP, un verificador remoto de un integrador o tokens de terceros vía token exchange.
2. **Librerías Node** (`@josepanz/guardian-*`): core criptográfico, adapters NestJS y Express, cliente saliente, widget de captcha y SDK React.
3. **Librerías Java** (`io.github.josepanz.guardian:*`): core con bytecode Java 8, que funciona en 8/11/17/18/21. Filtros servlet `javax` y `jakarta`, starters para Spring Boot 2.7 y 3.x, y cliente saliente. Se consumen con **Maven o Gradle**.
4. **`spec/`**: especificaciones normativas de cada algoritmo propio y **vectores de prueba JSON** compartidos. Node y Java deben producir byte a byte lo mismo. Es lo que mantiene "un repo, N lenguajes" sin divergencia.

Principios no negociables:

- **No se inventan primitivas criptográficas.** Los algoritmos propios de guardian (GKD-1, GAK-1, GRS-1, GEE-1, GCT-1) son construcciones sobre primitivas estándar y auditadas: HKDF/HMAC-SHA256, AES-256-GCM, ECDSA P-256, Ed25519 y Argon2id. La originalidad está en el diseño, no en la matemática.
- **Fallo cerrado por defecto.** Ningún guard deja pasar ante una configuración ausente. Si un modo es `open` o `shadow`, se elige explícitamente y se registra un warning al arrancar.
- **Genericidad total.** Sin nombres de empresas, productos, socios, hosts internos ni prefijos telefónicos fijos (todo parametrizado). Se usa `tenant`/`organization`. Los proveedores públicos (Twilio, Infobip, SES, SendGrid, Turnstile, hCaptcha, reCAPTCHA, AWS/GCP/Azure KMS, Vault) se pueden nombrar como adapters opcionales.
- **Cero referencias** a Claude/Anthropic/IA/"Generated with"/`Co-Authored-By` en commits, código, docs y nombres de archivo. Los docs para agentes se llaman `AGENTS.md` y `.context/`.

---

## 1. Layout del monorepo

```
guardian/
├─ spec/                       # normativo: algoritmos + vectores
│  ├─ GKD-1.md GAK-1.md GRS-1.md GEE-1.md GCT-1.md OTP.md TOKENS.md
│  ├─ vectors/*.json
│  └─ reference/               # generador independiente (Python 3.11, stdlib + cryptography)
├─ node/                       # pnpm workspace + turborepo
│  ├─ packages/
│  │  ├─ core/                 # @josepanz/guardian-core      (cero deps salvo `jose`; Node `^22.24.0 || >=24.24.0`)
│  │  ├─ nestjs/               # @josepanz/guardian-nestjs    (guards, decorators, módulo)
│  │  ├─ express/              # @josepanz/guardian-express   (middlewares)
│  │  ├─ client/               # @josepanz/guardian-client    (auth saliente + token manager)
│  │  ├─ captcha-widget/       # @josepanz/guardian-captcha-widget (web component + React)
│  │  └─ react/                # @josepanz/guardian-react     (provider, refresh multi-pestaña, CSRF)
│  └─ apps/
│     ├─ auth-server/          # NestJS 11 + Prisma + PostgreSQL + Redis opcional
│     ├─ login-ui/             # React + Vite: pantallas hospedadas de login, MFA, consentimiento, reset y registro (oleada 5)
│     └─ admin-console/        # React + Vite: administración (oleada 12)
├─ java/                       # Gradle Kotlin DSL multi-módulo (build del repo)
│  ├─ guardian-core/           # --release 8, deps: nimbus-jose-jwt, bcprov (Argon2/Ed25519 en Java 8)
│  ├─ guardian-servlet-javax/  # Filter para javax.servlet (Java 8+, Boot 2.x, Tomcat 9)
│  ├─ guardian-servlet-jakarta/# Filter para jakarta.servlet (Java 11+, Boot 3.x, Tomcat 10+)
│  ├─ guardian-client/         # firmado saliente (HttpURLConnection base + interceptor OkHttp opcional)
│  ├─ guardian-spring-boot2-starter/  # Boot 2.7, Java 8+
│  └─ guardian-spring-boot3-starter/  # Boot 3.x, Java 17+
├─ examples/
│  ├─ java-maven-boot2/  java-gradle-boot2/  java-maven-boot3/  java-gradle-boot3/  java-plain-java8/
│  └─ node-nestjs/  node-express/  react-spa/
├─ deploy/  docker/  k8s/ (kustomize base + overlays dev/qa/prod)
├─ docs/ (ARCHITECTURE.md, SECURITY-MODEL.md, ASVS-MAPPING.md, THREAT-MODEL.md, guías de instalación)
├─ .context/ (rules, agents, commands, skills, documentation)   AGENTS.md
├─ .github/ (workflows, CODEOWNERS, ISSUE_TEMPLATE, PR template, dependabot.yml)
├─ .gitlab/ (CODEOWNERS, merge_request_templates)   .gitlab-ci.yml
├─ LICENSE (Apache-2.0)  NOTICE  README.md  CONTRIBUTING.md  CODE_OF_CONDUCT.md  SECURITY.md  CHANGELOG.md
```

**Decisión del build Java:** el repo se construye con **Gradle** (una sola fuente de verdad: DRY). Publica artefactos Maven estándar (`pom` + `jar` + `sources` + `javadoc`), así que el consumidor elige Maven o Gradle. `examples/` tiene un consumidor Maven y uno Gradle por cada línea de Boot, y la CI los compila: esa es la prueba de que "sirve para Maven y Gradle". Si alguna vez se necesita un build Maven del propio repo, se agrega como espejo verificado, nunca a mano.

**Matriz de compatibilidad Java:**

| Módulo                        | Bytecode      | JDK probados en CI | Notas                                                                      |
| ----------------------------- | ------------- | ------------------ | -------------------------------------------------------------------------- |
| guardian-core                 | `--release 8` | 8, 11, 17, 18, 21  | Ed25519 vía BouncyCastle en <15, JCA nativo en >=15 (detección en runtime) |
| servlet-javax / boot2-starter | 8             | 8, 11, 17          | Spring Boot 2.7.x                                                          |
| servlet-jakarta               | 11            | 11, 17, 21         |                                                                            |
| boot3-starter                 | 17            | 17, 18, 21         | Spring Boot 3.x                                                            |
| guardian-client               | 8             | 8, 11, 17, 18, 21  |                                                                            |

Java 18 no es LTS: se prueba igual porque el usuario lo pidió explícitamente.

**Versionado:** lockstep. Una sola versión semver para todo el repo, con semantic-release y conventional commits. Lo publicado en npm (GitHub Packages, scope `@josepanz`), en Maven (GitHub Packages) y la imagen `ghcr.io/josepanz/guardian-auth-server` comparten número. Es KISS y evita la matriz de compatibilidad entre versiones de paquetes hermanos.

---

## 2. Algoritmos propios (normativos — van a `spec/` en la oleada 1)

Convenciones comunes:

- `LP(x)` = longitud uint16 big-endian ‖ bytes UTF-8 de `x`. Todo `info`/mensaje se arma **solo** con LP: se prohíben concatenaciones con separadores como `|`, que son ambiguas.
- `b64u` = base64url sin padding. `b62` = alfabeto `0-9A-Za-z`, big-endian, con largo fijo y relleno con `0` a la izquierda.
- Comparaciones de MAC/hash siempre en tiempo constante (`crypto.timingSafeEqual` / `MessageDigest.isEqual`).

### 2.1 GKD-1 — Derivación jerárquica de claves desde una master key

Corrige los defectos del diseño anterior: salt vacío, la misma clave usada para AES y para HKDF, y derivación sin contexto de tenant, cliente ni versión.

```
ROOT_v            = master key versión v (>=32 bytes; viene de KMS/Vault/env; NUNCA se usa directo)
PRK_v             = HKDF-Extract(salt = SHA-256("guardian/gkd/1"), IKM = ROOT_v)
K(purpose, v)     = HKDF-Expand(PRK_v, info = "gkd1" ‖ LP("purpose") ‖ LP(purpose) ‖ LP(dec(v)), L=32)
child(K, seg)     = HKDF-Expand(K,     info = "gkd1" ‖ LP("child")   ‖ LP(seg),                  L=32)
SK(purpose, v, [s1..sn]) = child(...child(K(purpose,v), s1)..., sn)
```

- `purpose` es una lista cerrada (enum en ambos lenguajes): `kek`, `apikey`, `apikey-lookup`, `refresh`, `captcha`, `csrf`, `otp`, `webhook`, `session`, `audit-chain`. Un propósito nuevo exige actualizar spec, vectores y las dos implementaciones.
- Los segmentos usan la forma `tipo:valor`, por ejemplo `tenant:acme`, `client:9fK2…`, `gen:3`.
- **Delegación de subárbol:** quien tiene `SK(apikey, v, [tenant:acme])` puede derivar las claves de los clientes de `acme` sin conocer `ROOT`. Así un tenant aislado o un edge puede validar en local sin tener secretos globales.
- **Rotación de la master key:** las versiones `v` tienen estados `active`, `verify-only` y `retired`. Se firma o emite solo con `active`, se valida con `active` o `verify-only`, y `retired` se rechaza. Un job retira una versión `verify-only` cuando ya no tiene credenciales vivas.
- Fuentes de `ROOT_v` (strategy `MasterKeyProvider`): `env` (solo para desarrollo, con warning), `file`, `vault`, `aws-kms`, `gcp-kms` y `azure-kv`. Con KMS se guarda `ROOT_v` envuelto y se desenvuelve al arrancar.

### 2.2 GAK-1 — Formato de API key derivada y rotable

```
key      = prefix "_" env "_" kid "_" secret "_" check
prefix   = configurable, [a-z]{2,8} (default "gdn"); permite reglas de secret-scanning
env      = [a-z0-9]{2,8} (p.ej. live, test, dev)
kid      = b62(12 bytes aleatorios) → 17 chars
secret   = b62(HMAC-SHA256(SK("apikey", v, ["tenant:"+t, "client:"+c, "gen:"+g]), "gak1" ‖ LP(kid) ‖ LP(env)))  → 43 chars
check    = b62(CRC32(prefix "_" env "_" kid "_" secret)) → 6 chars
```

- **Modo derivado (default):** el secreto no se guarda en ningún lado. La DB tiene `kid, tenantId, clientId, masterKeyVersion, generation, env, hint (últimos 4), status, scopes, expiresAt, allowedIps`.
- **Modo importado:** para keys generadas afuera. Se guarda `HMAC-SHA256(SK("apikey-lookup", v, []), secret)`, un hash con clave (peppered) y no un SHA-256 pelado.
- **Validación en capas**, de la más barata a la más cara: formato → CRC (descarta typos sin tocar la DB) → env → lookup de `kid` (caché LRU) → estado y expiración → recalcular y comparar en tiempo constante.
- **Rotación sin downtime:** `generation++`. La generación anterior queda válida hasta `graceUntil` (default 24 h, configurable de 0 a 30 días). **Revocación inmediata:** `status=revoked`, con push a los validadores por SSE (`/v1/credentials/revocations/stream`) más polling de respaldo. La caché positiva es de 60 s como máximo, sin stale-if-error para keys revocadas. Esto corrige la ventana de 900 + 300 s del diseño anterior.
- **Alternativa más robusta (GAK-1A, asimétrica):** el cliente registra una clave pública (ES256 obligatoria; Ed25519 opcional) y no hay secreto compartido. Autentica con `private_key_jwt` (RFC 7523) o firmando requests con GRS-1 asimétrico.

### 2.3 GRS-1 — Firma de requests HTTP (HMAC o asimétrica) con anti-replay

```
canonical = "GRS1\n" METHOD "\n" path "\n" canonicalQuery "\n" signedHeaders "\n" ts "\n" nonce "\n" hex(SHA-256(body))
  canonicalQuery: pares ordenados por clave y valor, RFC 3986 percent-encoding
  signedHeaders : "nombre:valor" en minúscula y trim, en el orden declarado, unidos por "\n"; host obligatorio
header    Authorization: GRS1-HMAC-SHA256 kid=<kid>,ts=<unix>,nonce=<b64u 16B>,headers=host;content-type,sig=<b64u>
          (o GRS1-ES256 / GRS1-ED25519 con firma asimétrica)
key HMAC = SK("webhook" | "apikey", v, [...]) según el contexto
```

- La skew de reloj es de ±300 s, configurable. **Primero se verifica la firma y después se consume el nonce**, con `SET NX` y TTL igual a 2 × skew. Sin store de nonces disponible responde 503 (fallo cerrado).
- Sirve tanto para requests entrantes de integradores como para webhooks salientes.

### 2.4 GEE-1 — Cifrado en reposo con contexto

```
KEK      = SK("kek", v, ["ctx:" + context])          context = "<tabla>.<columna>" (p.ej. "signing_key.private_key")
blob     = "gee1." dec(v) "." b64u(iv12) "." b64u(ciphertext ‖ tag16)
AAD      = "gee1" ‖ LP(dec(v)) ‖ LP(context) ‖ LP(recordId)
```

- El AAD con `recordId` impide mover un ciphertext de una fila a otra.
- Re-cifrado en la rotación: un job batch idempotente pasa los blobs de `v` a `v+1`.

### 2.5 GCT-1 — Token de captcha de un solo uso

```
token   = "gct1." b64u(payloadJSON) "." b64u(HMAC-SHA256(SK("captcha", v, ["site:"+siteId]), "gct1." ‖ payloadB64))
payload = { v, sid, cid, kind, lvl, act, host, ipH, iat, exp }
ipH     = b64u(HMAC(SK("captcha", v, ["ip"]), LP(ip) ‖ LP(yyyy-mm-dd))[0..16])
```

- El canje es de un solo uso: `cid` único en `captcha_redemption`.

### 2.6 Tokens y sesiones (TOKENS.md)

- **Access token:** JWT ES256 por defecto (RS256 y EdDSA configurables), con `kid`. JWKS con la clave activa más las retiradas, mientras siga vivo algún token firmado con ellas.
  - Claims: `iss sub aud exp iat nbf jti sid tid client_id scope amr acr auth_time` y `cnf`, este último cuando el token está ligado por DPoP o mTLS.
  - TTL de 5 a 15 min.
  - Modo `embedded` (permisos dentro del token) o `reference` (los permisos se resuelven con introspección, RFC 7662). Se elige por audience.
- **Refresh token:** opaco, `grt1_` + b64u(32 B). Se guarda `HMAC(SK("refresh"), token)`.
  - Rota en cada uso, agrupado en familias.
  - Detección de reuso **atómica**: `updateMany where usedAt is null`; si `count = 0`, se revoca la familia. Corrige la carrera leer-y-después-escribir.
  - Tiene TTL absoluto de sesión y TTL de inactividad.
- **Cookies (patrón BFF):**
  - `__Host-gdn_at` y `__Host-gdn_rt`, con `HttpOnly`, `Secure` y `SameSite=Strict` (Lax configurable).
  - El refresh tiene un path acotado. No usa el prefijo `__Host-`; usa `__Secure-` con `Path=/oauth2/token`.
- **CSRF:** double-submit firmado (`b64u(rand16).b64u(HMAC(SK("csrf"), sid ‖ rand))`) en el header `X-CSRF-Token` para todo método no seguro autenticado por cookie. Además se valida `Origin`/`Sec-Fetch-Site`.
- **CORS:** allowlist explícita por cliente. Jamás se refleja el origen cuando se mandan credenciales.

### 2.7 OTP (OTP.md)

- **TOTP/HOTP:** RFC 6238/4226, SHA-1/256/512 y 6 u 8 dígitos. Se tolera ±1 paso de tiempo y no se acepta dos veces el mismo paso (se guarda `lastUsedStep`). El secreto se cifra con GEE-1.
- **OTP por email y SMS:** 6 a 8 dígitos generados con CSPRNG, TTL de 5 min y 5 intentos como máximo. Se guarda `HMAC(SK("otp"), challengeId ‖ code)`. Hay cooldown entre reenvíos.
- **Códigos de recuperación:** 10 códigos de un solo uso, guardados con Argon2id.
- **WebAuthn/passkeys** (oleada 8): con `@simplewebauthn/server`.

### 2.8 Contraseñas

- Hash con **Argon2id** (m = 19 MiB, t = 2, p = 1, los parámetros de OWASP). El pepper con HMAC es opcional.
- **Rehash** transparente cuando cambian los parámetros.
- **Política NIST 800-63B:**
  - mínimo 12 caracteres, máximo 128;
  - sin reglas de composición forzada;
  - chequeo contra una lista de contraseñas filtradas, con la API k-anonymity de HIBP opcional y una lista local de respaldo;
  - **sin vencimiento periódico** salvo que la config lo active.
- **Lockout progresivo** por cuenta y por IP, con backoff exponencial. Ante un usuario inexistente se compara contra un hash señuelo para que el tiempo de respuesta no revele si la cuenta existe.

### 2.9 Prácticas tomadas de los HSM, sin funciones de pago (GKB-1 y ceremonia de claves)

Toma conceptos de los HSM de pago y de propósito general, pero **sin** implementar nada de pagos: nada de PIN, DUKPT, ZPK ni TR-31 de pagos. Eso queda para una etapa posterior y aparte. El repo `hsm-thales-client` no se toca.

- **GKB-1 — Key block con atributos ligados** (idea de TR-31, generalizada). Toda clave que guardian guarda o exporta viaja envuelta con un header autenticado:

  ```
  header  = "GKB1" ‖ LP(alg) ‖ LP(usage) ‖ LP(mode) ‖ LP(exportability) ‖ LP(dec(v)) ‖ LP(kid) ‖ LP(notAfter ISO-8601 | "")
            usage ∈ {sign, verify, encrypt, decrypt, wrap, unwrap, derive, mac}; mode ∈ {both, generate-only, verify-only}
            exportability ∈ {none, trusted, any}
  KBPK    = SK("kek", v, ["ctx:gkb1"])
  block   = "gkb1." b64u(header) "." b64u(iv12) "." b64u(AES-256-GCM(KBPK, iv, keyBytes, AAD=header))
  ```

  - El código que desenvuelve una clave **hace cumplir** el uso: una clave `verify-only` no puede firmar, y una con `exportability=none` no se exporta jamás. Cualquier intento lanza un error y queda en la auditoría.

- **KCV / huella:**
  - Para claves simétricas: `kcv = hex(HMAC-SHA256(key, "gkb1-kcv"))[0..6]`. No usa AES-ECB de ceros, para no revelar nada útil.
  - Para claves públicas: el thumbprint JWK de RFC 7638.
  - Se muestra en importaciones y ceremonias para verificar sin exponer la clave.
- **Ceremonia de master key con dual control y split knowledge:**
  - **Modo componentes:** `ROOT = C1 ⊕ C2 ⊕ … ⊕ Cn`. Cada custodio carga su componente con su KCV, y ninguno ve la ROOT.
  - **Modo Shamir k-de-n:** se usa la construcción de SLIP-0039 sin la capa mnemónica. GF(256) byte a byte, shares con índice y un checksum HMAC del secreto, en `spec/SSS-1.md`.
  - CLI `guardian-keyceremony` (Node y Java) con los comandos `generate`, `split`, `combine` y `verify-kcv`. Imprime los shares una sola vez y nunca los escribe a disco salvo con `--out` explícito.
- **Higiene de material de claves:**
  - borrado best-effort de los buffers sensibles (`fill(0)` / `Arrays.fill`);
  - nunca se usan `String` para secretos en Java (solo `byte[]`/`char[]`);
  - ni `toString` ni `toJSON` exponen material de claves (se sobrescriben y enmascaran).
- **Auditoría de operaciones con claves:** se registra cada generate, import, export, rotate y destroy, con actor, KCV y motivo, en la cadena `audit-chain`.
- **Interfaz `MasterKeyProvider` preparada para HSM:** además de `env`, `file` y los KMS, deja declarado un provider `pkcs11` (Luna o cualquier HSM PKCS#11). La implementación real queda para la etapa HSM posterior, y hoy lanza `NotImplemented` con un mensaje claro.

### 2.10 Post-cuántico: modo híbrido y modo PQ completo (GPQ-1)

Aclaraciones de alcance:

- El "cifrado cuántico" de verdad (QKD) necesita hardware óptico, así que queda fuera.
- Lo que sí se implementa es **criptografía post-cuántica (PQC)** con los estándares NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) y FIPS 205 (SLH-DSA). Se ofrece en dos perfiles: **híbrido** (clásico + PQ) y **PQ completo**.
- Lo simétrico de guardian ya resiste a un atacante cuántico: AES-256, HMAC-SHA256 y HKDF quedan en una seguridad efectiva de alrededor de 128 bits frente a Grover. Por eso GKD, GAK, GRS-HMAC, GEE, GCT y GKB no cambian. Lo que hay que migrar es lo asimétrico: firmas de tokens, intercambio y transporte de claves, y TLS.

Componentes:

- **Agilidad criptográfica:** todo formato lleva un identificador de algoritmo o versión (ya lo tienen: `gee1`, `gkb1`, `kid`). Hay un registro central de algoritmos permitidos por perfil (`classic`, `hybrid`, `pq`), configurable por tenant y por cliente. Nada queda hardcodeado.
- **GHE-1 — Envelope híbrido** (cifrado de datos y transporte de claves hacia un destinatario):
  - **KEM:** `X-Wing`, que combina X25519 y ML-KEM-768 según draft-connolly-cfrg-xwing-kem. No se inventa un combinador: se usa el publicado.
  - **KEM del perfil `pq`:** ML-KEM-1024 solo.
  - **KDF:** HKDF-SHA256 con `info = "ghe1" ‖ LP(kemId) ‖ LP(context)`.
  - **AEAD:** AES-256-GCM.
  - **Formato:** `ghe1.<kemId>.<b64u(kemCiphertext)>.<b64u(iv)>.<b64u(ct‖tag)>`.
  - Sigue la estructura de HPKE (RFC 9180) en modo base. Si una librería ofrece HPKE con X-Wing, se usa con el mismo formato exterior.
  - Usos: exportar claves GKB-1 a otra instancia, cifrar secretos para un integrador y respaldar la master key con shares cifrados por custodio.
- **Firmas de tokens:**
  - **Perfil `hybrid`:** el JWS usa la serialización JSON general (RFC 7515 §7.2.1) con **dos** firmas, ES256 y ML-DSA-65. Un verificador que solo conoce lo clásico valida ES256. Uno que conoce PQ exige las dos.
  - **Header compacto:** para clientes que solo aceptan formato compacto, el token compacto lleva ES256 y además el claim `pqs`, una firma ML-DSA-65 sobre `header.payload`. Es opcional.
  - **Perfil `pq`:** JWS compacto con `alg: "ML-DSA-65"`, siguiendo el identificador del draft JOSE para ML-DSA. SLH-DSA-SHA2-128s queda para firmas de larga vida (raíz de confianza y firmas de releases).
  - La JWKS publica claves `kty: "AKP"` (draft JOSE ML-DSA) junto a las EC.
- **GAK-1A PQ:** un cliente M2M puede registrar una clave pública ML-DSA-65 para `private_key_jwt` y para GRS-1 asimétrico (`GRS1-MLDSA65`).
- **TLS:** guía y config para el grupo híbrido `X25519MLKEM768`.
  - Node 22 con OpenSSL 3.5 lo trae si está compilado así: se detecta en runtime y se documenta.
  - En Java, con BouncyCastle JSSE, o nativo desde JDK 24 cuando esté disponible.
  - En el ingress de k8s, un ejemplo nginx/envoy con el grupo híbrido.
- **Librerías:**
  - **Node:** `@noble/post-quantum`, pura TS. Si `node:crypto` expone ML-KEM o ML-DSA de forma nativa, se usa eso y noble queda de respaldo.
  - **Java:** BouncyCastle `bcprov-jdk18on` ≥ 1.80, con ML-KEM, ML-DSA y SLH-DSA, compatible con Java 8. Desde JDK 24 se usa el proveedor nativo (JEP 496/497), detectado en runtime.
- **Vectores:** los KAT oficiales de NIST (ACVP) para ML-KEM y ML-DSA, más los de X-Wing del draft, en `spec/vectors/pq/`. **Las firmas ML-DSA no son deterministas por defecto:** los vectores usan la variante determinista o verifican firmas dadas, en vez de comparar bytes.
- **Advertencia** en el README: PQC estandarizada en 2024, librerías nuevas y JOSE para ML-DSA todavía en draft. Por eso el perfil por defecto es `classic`, con `hybrid` recomendado para datos de larga vida.

---

## 3. auth-server — capacidades

**Protocolos (OAuth 2.1 + BCP RFC 9700):**

- Endpoints:
  - `/.well-known/openid-configuration`, `/.well-known/oauth-authorization-server` y `/.well-known/jwks.json`;
  - `/oauth2/authorize`, `/oauth2/token`, `/oauth2/introspect` (RFC 7662), `/oauth2/revoke` (RFC 7009) y `/oauth2/par` (RFC 9126);
  - `/userinfo`, `/oauth2/logout` (RP-initiated) y `/oauth2/device_authorization` (oleada 5b, opcional).
- Grants:
  - `authorization_code` con **PKCE S256 obligatorio**;
  - `client_credentials`;
  - `refresh_token`;
  - `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693);
  - `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523).
  - **Prohibidos:** `implicit` y `password`.
- Autenticación de clientes: `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth` (RFC 8705, detrás de un proxy de confianza) y `gak1_api_key`.
- Proof of possession: **DPoP** (RFC 9449), opcional por cliente.

**Fuentes de identidad (`IdentitySource`, patrón strategy, configurables por tenant):**

1. `internal`: usuarios en la propia DB (Argon2id, MFA y lockout).
2. `oidc-federation`: IdP externo. Con `authorization_code`, el usuario se aprovisiona JIT.
3. `ldap`: bind y búsqueda configurables, con `ldapts`.
4. `remote-verifier`: **para integradores que no alojamos**.
   - Guardian envía las credenciales al endpoint del integrador, firmadas con GRS-1.
   - El integrador responde `{subject, claims}`, también firmado.
   - Guardian emite **sus** tokens.
5. `trusted-issuer`: **token exchange**. Un tercero presenta su JWT y guardian lo valida con la JWKS de ese emisor, registrada y con restricciones de `iss`, `aud`, algoritmos y claims mapeados. A cambio emite un token propio con `act` (delegación).
6. **Aprovisionamiento JIT con reglas:** rulesets de allow/deny por email o dominio con operadores `equals | suffix | glob | regex`. Las regex corren con **RE2**, para evitar ReDoS. Las reglas se evalúan por tenant.

**Autorización:**

- RBAC con `Role`, `Permission` (`recurso:acción`, comodín `recurso:*`), asignaciones directas con `expiresAt` y membresía por tenant.
- ABAC liviano: condiciones `tenantId`, `ownerId` y `ipRange` evaluadas por `PolicyEvaluator`.
- Los scopes de los clientes M2M usan `dominio:acción`.
- **La API de administración exige permisos explícitos en cada endpoint.** Hay un test e2e que recorre todas las rutas y falla si alguna queda sin `@RequirePermissions` o `@Public` (anti-BFLA). Ownership: "no existe" y "no es tuyo" responden los dos 404 (anti-BOLA).
- Para cambios sensibles (asignar roles de admin, crear tenants) hay un flujo **maker-checker** opcional.

**M2M e integradores:** se modelan como `Source` (sistema que expone APIs) y `Consumer` (sistema que llama), más las credenciales del consumer: GAK-1, GAK-1A, secret o mTLS. Cada consumer tiene scopes, IP allowlist, rate limit propio y vencimiento. El alta y la rotación se hacen por API y por consola. **El secreto se muestra una sola vez.**

**API Client unificado.** El consumer se presenta con una de 4 formas de autenticación, que se habilitan por cliente:

| Modo                 | Cómo viaja                                                                        | Qué valida guardian                                                            |
| -------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `basic`              | `Authorization: Basic base64(client_id:secret)` en cada request, sin emitir token | Hash con clave del secreto, estado, scopes, IP y rate limit                    |
| `api_key`            | `x-api-key: <GAK-1>`                                                              | Validación en capas de GAK-1                                                   |
| `client_credentials` | OAuth `POST /oauth2/token` y después `Bearer <JWT>` (5 a 15 min)                  | La credencial en el token endpoint; después solo el JWT (JWKS o introspección) |
| `signed`             | GRS-1, HMAC o asimétrico                                                          | Firma, ts, nonce y scopes                                                      |

- **Configuración compartida por los 4 modos:**
  - scopes `dominio:acción`, con comodín `dominio:*`, hasta 50 por cliente;
  - `allowedIps` en CIDR, hasta 50, evaluados contra la IP real según los proxies de confianza;
  - `rateLimitPerMinute` y `burst`;
  - `expiresAt`;
  - `status` (`active`, `suspended`, `revoked`), con `statusReason` y actor;
  - `lastUsedAt`, que se actualiza como mucho una vez por minuto;
  - `allowedAuthModes`.
- **Perfiles de cliente (`ClientProfile`):** son políticas con nombre y configurables por tenant, que el cliente hereda y puede endurecer pero nunca relajar. Ejemplos de seed:
  - `bff`: scope `portal:*`, `basic` o `client_credentials`, IP opcional;
  - `backoffice`: IP obligatoria, solo `signed` o `client_credentials` con `private_key_jwt`, 60 requests por minuto;
  - `integrator`: `api_key` o `signed`, vencimiento obligatorio de 365 días como máximo.
- **Secreto de `basic` y `client_secret_*`:**
  - 32 bytes de CSPRNG en formato `gcs1_<b64u>`, mostrado una sola vez;
  - se guarda `HMAC-SHA256(SK("apikey-lookup", v, []), secret)`, **no bcrypt ni Argon2**: un secreto de 256 bits no necesita un hash lento, y en `basic` el hash se calcula en cada request;
  - caché de verificación positiva de 60 s, con clave igual a un hash del header, invalidada por el feed de revocaciones;
  - **regeneración** con período de gracia opcional: el secreto anterior sigue válido hasta `graceUntil`, 0 por defecto.
- **Anti-enumeración:** si el `client_id` no existe, se calcula igual el HMAC contra un valor señuelo y se responde el mismo 401 genérico, con el mismo tiempo.
- **Guards y decorators:**
  - `@ClientAuth({ modes?, profile? })`, `@RequireScopes('dominio:acción', …)` (any o all) y `@CurrentClient()`;
  - en Java, `@PreAuthorize("hasAuthority('SCOPE_dominio:acción')")`.
  - Un endpoint puede aceptar varias identidades con `anyOf(userJwt, client)`.
- **Ciclo de vida:** create, regenerate secret, toggle status con motivo, update settings, delete lógico y listado paginado. Todo queda en la auditoría y la consola lo expone.

**MFA y step-up:** TOTP, OTP por email y SMS, WebAuthn y códigos de recuperación. La política MFA es por tenant y por rol. Un endpoint sensible puede exigir `acr` mínimo o `max_age`; si el token no alcanza, se responde `401` con `WWW-Authenticate: error="insufficient_user_authentication"` (RFC 9470).

**Notificaciones** (strategy con cadena de failover y circuit breaker por proveedor):

- SMS: `twilio`, `infobip`, `aws-sns` y `console`.
- Email: `smtp`, `ses`, `sendgrid` y `console`.
- Plantillas con i18n.
- Un ledger guarda cada envío con el destinatario enmascarado.
- El prefijo telefónico por defecto sale de la config.

**Captcha propio + gateway:**

- Tipos de desafío (plugin `ChallengeKind`):
  - `pow`: dificultad adaptativa;
  - `arithmetic`;
  - `riddle`: banco de preguntas configurable por sitio, con i18n; la respuesta se normaliza y se guarda con HMAC;
  - `slider`: el offset se valida en el servidor;
  - `honeypot` y señales de timing (siempre activos).
- **Escalera de riesgo configurable por sitio:** la puntuación se calcula a partir de fallos recientes, reputación de IP o ASN opcional y señales. Cada umbral escala al siguiente tipo, y en el último escalón se puede pasar a un proveedor externo.
- **Modo gateway:** adapters para Turnstile, hCaptcha y reCAPTCHA, con failover al motor local.
- API `siteverify` compatible con Turnstile.
- Sitekey y secreta con rotación y período de gracia.
- **Proxies de confianza explícitos** (CIDR) para tomar la IP de `X-Forwarded-For`. `frame-ancestors` se arma con los hostnames del sitio, nunca `*`.
- Métricas por hora.

**Transversal:**

- Rate limiting con Redis (y fallback en memoria por pod con warning), por IP, por credencial y por cuenta, en **todos** los endpoints de autenticación.
- Auditoría append-only con hash encadenado `audit-chain`, que permite detectar manipulación.
- Logs estructurados sin PII ni secretos, `traceId`, OpenTelemetry y health `/health/live|ready`.
- Headers de seguridad con helmet (CSP estricta) y validación de entrada con `class-validator` en whitelist con `forbidNonWhitelisted`.
- Errores genéricos hacia afuera: nunca se reenvía el error de un IdP externo.

---

## 4. Lo que corrige respecto del diseño anterior (para el README/SECURITY-MODEL)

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

---

## 5. Reglas comunes para el agente ejecutor (se copian en cada prompt)

1. Repo: `C:\workspace\guardian`. Rama de trabajo: `feature/w<N>-<slug>` creada desde `develop`. Al cerrar, merge `--no-ff` a `develop` **solo si la oleada lo indica**. No pushear.
2. **No leer otros repos de `C:\workspace`.** Todo el diseño está en este WORKPLAN y en `spec/`. Si algo falta, se elige la opción más simple y segura y se anota en el reporte.
3. Genericidad y cero referencias a IA (§0). Tampoco se usan `merchant`, nombres de las empresas de origen (se chequean con una lista local no versionada), nombres de bancos, países ni dominios reales; en ejemplos, `example.com`/`example.org`. Chequeo exacto: `git grep -n -i -w -E "claude|anthropic|merchant" -- . ':!docs/WORKPLAN.md' ':!LICENSE'` debe salir vacío. El `-w` evita el falso positivo `MERCHANTABILITY` del texto oficial de Apache.
4. **TypeScript:** strict, sin `any` (se usa `unknown` con narrowing), ESM con exports dual ESM/CJS para las librerías (tsup) y Node `^22.24.0 || >=24.24.0` en todo el monorepo (`@types/node` en `^22`, el mínimo soportado; target `es2023`/`node22`). **Java:** sin dependencias más allá de las listadas en §1; `Optional` y streams sí; nada de `var`, records ni APIs posteriores a 8 en los módulos `--release 8`.
5. Todo algoritmo del §2 se implementa **contra los vectores de `spec/vectors`**. Un test que no carga vectores no cuenta como prueba de conformidad.
6. Cada archivo de mecanismo lleva un comentario de cabecera corto: qué patrón aplica (strategy, adapter, chain, template method…) y por qué. Sin prosa larga. Los comentarios y docs van en español; los identificadores, en inglés.
7. **Seguridad:** comparaciones en tiempo constante, CSPRNG (`crypto.randomBytes` / `SecureRandom`), nunca loguear secretos, tokens ni PII (enmascarar), validar toda entrada y fallar cerrado.
8. **Toolchain de la máquina:**
   - Instalados: Node 22.24.0 y 24.24.0 (nvm, sin `nvm use`: se antepone al `PATH`), pnpm 10.18 (vía `corepack enable pnpm`), **solo JDK 8** (`C:\Program Files\Java\jdk1.8.0_202`), Python 3.13 con `cryptography` 50 y Docker 29.
   - No hay Gradle ni Maven instalados. El wrapper se genera con **Gradle 8.14.x**: es la última línea que corre sobre JDK 8; Gradle 9 exige 17. Se baja el zip de la distribución al scratchpad, se corre `gradle wrapper --gradle-version 8.14.3` y el wrapper se commitea.
   - JDK 11/17/21 se obtienen con Gradle toolchains y auto-provisioning (plugin `org.gradle.toolchains.foojay-resolver-convention`, en `~/.gradle/jdks`). No se instala nada en el sistema.
   - Maven para los ejemplos: el wrapper `mvnw` de cada ejemplo.
   - **PATH de Node 24 (obligatorio antes de cualquier comando de Node, pnpm o tsc):** `export PATH="/c/Users/josep/AppData/Local/nvm/v24.24.0:$PATH"` y verificar que `node -v` dé `v24.24.0`. No usar `nvm use` ni cambiar el Node global. Para probar el core en Node 22: anteponer `/c/Users/josep/AppData/Local/nvm/v22.24.0` y correr vitest con ese Node.
   - **Bloqueo conocido (oleada 0): resuelto (oleada 3).** Gradle corre ahora sobre JDK 21 (`JAVA_HOME` apuntando al JDK 21 local; el `JAVA_HOME` del sistema no sirve) con foojay 1.0.0, que provisiona los JDK 11 y 17 en `~/.gradle/jdks`; los JDK 8 y 21 locales se declaran en `~/.gradle/gradle.properties`. Los módulos `--release 8` compilan con toolchain 8 real, `guardian-servlet-jakarta` (11) y `guardian-spring-boot3-starter` (17) están habilitados en `settings.gradle.kts` y ya no hay `TODO(toolchain)`. Spotless 7 y google-java-format 1.25 reemplazan a las versiones que corrían en JDK 8.
9. **Recursos de la PC:** jest/vitest con `--maxWorkers=2` y Gradle con `--max-workers=2`. Nunca build, test y lint en paralelo. No levantar servicios en segundo plano y no reinstalar dependencias ya presentes.
10. **DoD de cada oleada:** la indicada en la oleada, más `pnpm -r lint && pnpm -r build && pnpm -r test` en lo que toque Node y `./gradlew build` en lo que toque Java. Todo en verde. Si algo previo ya fallaba, se reporta y no se arregla lo ajeno.
11. **Commits:** conventional commits en español (`feat(core): …`), pocos y lógicos. Sin trailers.
12. **Reporte final** (máx. 300 palabras, sin código): qué se hizo, archivos clave, dependencias agregadas, env vars nuevas, resultados de DoD con números, y stubs o pendientes.

---

## 6. Gitflow (lo detalla `.context/rules/git-workflow.md` en la oleada 0)

- Ramas permanentes:
  - `master`: producción y release estable;
  - `develop`: prerelease `-develop.N`;
  - `qa`: prerelease `-qa.N`.
- Ramas de trabajo:
  - `feature/<slug>`, `bugfix/<slug>` y `chore/<slug>` nacen de `develop` y vuelven con PR/MR y merge commit;
  - `release/<x.y>` de `develop` a `qa` y a `master`;
  - `hotfix/<slug>` desde `master`, con backport obligatorio a `develop` y `qa`.
- Ramas puente `-dev`/`-qa` del flujo del starter: **opcionales**, documentadas para cuando haya varias personas.
- Protecciones, cuando se pushee:
  - `master`, `qa` y `develop` protegidas;
  - PR con CI verde y 1 revisión (con bypass del owner);
  - historial lineal **no** exigido, porque se usan merge commits;
  - tags firmados por semantic-release.

---

## 7. CI/CD, Docker y Kubernetes (lo implementa la oleada 11)

**GitHub Actions** (`.github/workflows/`):

| Workflow       | Qué hace                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ci-node.yml`  | Filtro de paths `node/**` y `spec/**`. pnpm con caché, `turbo` con caché remota opcional. Matriz Node 22 y 24, ambas en la última versión de seguridad de su línea, para `packages` y `apps`. Un chequeo programado avisa (abre un issue) cuando sale un release de seguridad de Node, y dependabot cubre `docker` y `github-actions`. Orden: lint → types → test → build (fail fast). Cobertura con umbral 80/70/80/80. |
| `ci-java.yml`  | Filtro de paths `java/**`, `spec/**` y `examples/java-*`. Matriz JDK 8/11/17/18/21 según §1 (`actions/setup-java` temurin). Caché de Gradle. Build de los 5 ejemplos: 2 con Maven, 2 con Gradle y 1 con Java 8 plano.                                                                                                                                                                                                    |
| `ci-spec.yml`  | Corre el generador de referencia en Python y falla si los vectores commiteados difieren.                                                                                                                                                                                                                                                                                                                                 |
| `security.yml` | CodeQL (JS/TS y Java), Semgrep (perfiles OWASP), gitleaks con la regla del prefijo GAK-1, OWASP Dependency-Check para Java, `pnpm audit`, Trivy sobre la imagen, OpenSSF Scorecard y dependency-review en PR.                                                                                                                                                                                                            |
| `release.yml`  | En `master`/`develop`/`qa`: semantic-release (lockstep) → publica npm y Maven en GitHub Packages → imagen multi-arch con buildx → SBOM CycloneDX → firma cosign keyless → attestation de provenance.                                                                                                                                                                                                                     |
| `deploy.yml`   | kustomize apply por ambiente, solo si existe el secreto `KUBE_CONFIG_B64`; si no existe, se omite sin fallar.                                                                                                                                                                                                                                                                                                            |

**GitLab CI** (`.gitlab-ci.yml` más `ci/gitlab/*.yml` con `include`): mismas etapas `lint → test → build → security → release → deploy`. Usa `rules:changes` por path y `parallel:matrix` para los JDK y las versiones de Node. Las plantillas de seguridad de GitLab (SAST, Secret-Detection, Dependency-Scanning y Container-Scanning) complementan a los escáneres propios. Publica en el Package Registry y el Container Registry del proyecto. **Ninguna de las dos CI depende de la otra.**

**Docker** (`deploy/docker/auth-server.Dockerfile`):

- Multi-stage `deps → build → prune → runtime`.
- `pnpm fetch` + `pnpm install --offline --frozen-lockfile` con caché de BuildKit (`--mount=type=cache`), y `pnpm deploy --prod` para aislar la app.
- Runtime `gcr.io/distroless/nodejs24-debian12:nonroot` con Node `24.24.0` (build sobre `node:24.24.0`; fijar por digest) o alpine con usuario no-root, configurable.
- `prisma generate` en build y migraciones como Job separado, nunca en el arranque.
- Labels OCI, HEALTHCHECK y filesystem de solo lectura compatible.
- `.dockerignore` estricto. Tag por versión y por SHA, **nunca `latest` en prod**.
- Ejemplos Java: imagen con layered jar más un runtime `jlink` mínimo para la línea Java 17/21.

**docker-compose.yml:** postgres, redis, mailpit (SMTP fake), auth-server, `migrate` (one-shot) login-ui y admin-console. Perfiles `core` y `full`.

**Kubernetes** (`deploy/k8s`, kustomize):

- `base`: Deployment, Service, ConfigMap, ServiceAccount, HPA (CPU y memoria), PDB, NetworkPolicy (default-deny más egress a DB, Redis y SMTP), Job de migraciones y CronJobs (purga y retiro de master keys).
- `securityContext` restringido: `runAsNonRoot`, `readOnlyRootFilesystem`, `drop ALL`, `seccompProfile: RuntimeDefault`.
- Requests y limits obligatorios. Probes liveness, readiness y startup. `topologySpreadConstraints`.
- Overlays `dev`, `qa` y `prod` con réplicas y recursos propios.
- Secrets de ejemplo con ExternalSecrets y Vault, comentados, más `secret.example.yaml`.
- Ingress con cert-manager comentado.

---

## 8. Oleadas

Cada oleada indica: **Alcance**, **DoD específica** y **Commit(s)**. Todas cumplen además las reglas del §5.

### Oleada 0 — Bootstrap, gobierno y capa para agentes

- **Workspaces:** `node/` con pnpm workspace, turborepo, tsconfig base, eslint flat, prettier, vitest (librerías) y jest (server); paquetes vacíos que compilan. `java/` con Gradle Kotlin DSL (wrapper 8.x), `settings.gradle.kts` con los 6 módulos vacíos, toolchains, convention plugin `guardian.java-library` (release target por módulo, javadoc, sources, publishing a GitHub Packages) y Spotless (google-java-format).
- **Raíz:**
  - `LICENSE` Apache-2.0 completa y `NOTICE`;
  - `README.md` con visión, matriz de compatibilidad, mapa de paquetes y enlaces;
  - `CONTRIBUTING.md` con setup, gitflow, commits, DoD, cómo agregar un propósito GKD, un grant o un proveedor, y paridad de vectores;
  - `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, contacto por GitHub Security Advisories, sin email personal);
  - `SECURITY.md` (versiones soportadas, reporte privado por GitHub Advisories, SLA y alcance);
  - `CHANGELOG.md` vacío;
  - `.editorconfig`, `.gitattributes` (LF y `*.sh` ejecutable) y `.gitignore`.
- **GitHub y GitLab:**
  - `.github/CODEOWNERS` (`* @josepanz`, con secciones por área), `pull_request_template.md`, `ISSUE_TEMPLATE/` (bug, feature y security → advisories) y `dependabot.yml` (npm, gradle, github-actions, docker);
  - `.gitlab/CODEOWNERS` y `merge_request_templates/default.md`.
- **Hooks y release:** husky, commitlint y lint-staged, más `release.config.cjs` (semantic-release lockstep, ramas master/develop/qa) **sin CI todavía**.
- **Capa para agentes:** `AGENTS.md` (análogo al del starter: capas, convenciones, comandos, DoD y genericidad) y `.context/`:
  - `CONTEXT.md` (índice);
  - `rules/`: `architecture.md`, `typescript.md`, `java.md` (multi-versión: qué se puede usar en cada `--release`), `crypto.md` (reglas del §2 y "no inventar primitivas"), `security.md` (checklist ASVS L2, API Top 10, RFC 9700), `spec-parity.md` (todo cambio de algoritmo toca spec, vectores, Node y Java en el mismo PR), `test.md`, `error-handling.md`, `database-conventions.md`, `git-workflow.md` (§6), `infra.md` y `datetime.md`;
  - `agents/`: `code-reviewer.md`, `security-auditor.md`, `crypto-reviewer.md`, `parity-checker.md`, `db-advisor.md` y `testing-agent.md`;
  - `commands/`: `code-review.md`, `security-review.md`, `threat-model.md`, `parity-check.md`, `add-grant.md`, `add-identity-source.md`, `add-notification-provider.md`, `add-challenge-kind.md`, `commit.md` y `feature-delivery.md`;
  - `skills/`: `feature-delivery/SKILL.md`, `openspec-workflow/SKILL.md` y `spec-vector-update/SKILL.md`;
  - `documentation/`: `SDD_template.md` y `manual-tdd-sdd.md`.
- **Otros:** `openspec/` con README, `config.yaml` y templates (proposal, design, spec, tasks). Copiar `docs/WORKPLAN.md` tal cual (ya existe).
- **DoD:** `pnpm install && pnpm -r build` OK. `cd java && ./gradlew build --max-workers=2` OK. `commitlint` funciona. `grep -riE "claude|anthropic|merchant"` sin resultados, salvo esta línea del WORKPLAN.
- **Commits:** `chore: bootstrap del monorepo node y java`, `docs: gobierno del repositorio y licencia apache-2.0`, `docs: capa de contexto para asistentes y openspec`. Merge a `develop`.

### Oleada 1 — `spec/` y vectores

- Escribir `spec/GKD-1.md`, `GAK-1.md`, `GRS-1.md`, `GEE-1.md`, `GCT-1.md`, `GKB-1.md`, `SSS-1.md`, `OTP.md` y `TOKENS.md` (GHE-1 y PQ van en la oleada 3b), normativos, con MUST/SHOULD (RFC 2119), a partir del §2.
- `spec/reference/` en Python 3.11 (stdlib más `cryptography`) que genera `spec/vectors/*.json`. Cada vector lleva `description`, `inputs` en hex/utf8 y `expected`. Mínimo 8 vectores por algoritmo, incluidos casos borde: unicode en segmentos, segmentos vacíos (rechazo), body vacío, query repetida, IV fijo (**solo** en los vectores) y CRC inválido.
  - **Vectores negativos:** firmas alteradas, ts fuera de skew, generación vencida.
  - **TOTP:** incluir los vectores del Apéndice B de RFC 6238. **HKDF:** incluir los casos 1 a 3 de RFC 5869 como sanity check.
- `spec/README.md` explica cómo regenerar y la regla de paridad.
- **DoD:** `python spec/reference/generate.py --check` produce vectores idénticos a los commiteados.
- **Commit:** `docs(spec): especificación normativa y vectores de conformidad`.

### Oleada 2 — `@josepanz/guardian-core` (Node)

- Implementa: GKB-1 con enforcement de uso, KCV, SSS-1 (componentes XOR y Shamir), CLI `guardian-keyceremony` y GKD-1 (con `MasterKeyProvider` y los providers `env`, `file`, más una interfaz para KMS), GAK-1 (encode, parse, validación en capas y modo importado), GRS-1 (sign y verify con interfaz `NonceStore`, con implementaciones memory y redis vía `ioredis` como peer opcional), GEE-1, GCT-1, TOTP/HOTP, OTP de email y SMS, CSRF firmado, Argon2id (`@node-rs/argon2`), base62 y LP, y utilidades JWT sobre `jose` (verify con JWKS remota y caché, sign ES256).
- Tests: carga **todos** los vectores, más property-tests con `fast-check` para encode/parse.
- **DoD:** cobertura ≥ 90 % en core. Bundle ESM/CJS con `.d.ts`.
- **Commit:** `feat(core-node): primitivas guardian conformes a spec`.

### Oleada 3 — `guardian-core` (Java, bytecode 8)

- La misma API conceptual (incluidos GKB-1, SSS-1 y la CLI de ceremonia como `main` del jar), con estilo idiomático Java: builders, excepciones checked solo en I/O y `Optional`.
- HKDF propio sobre `Mac`. AES-GCM con JCA. Argon2id con BouncyCastle. JWT con nimbus.
- Ed25519: nativo si `Runtime.version() >= 15` (por reflexión), y si no, BouncyCastle.
- JUnit 5 con tests parametrizados que leen `../../spec/vectors`.
- **DoD:** `./gradlew :guardian-core:build` OK. Workflow local que lo prueba en JDK 8 y 21 (via toolchains) en verde.
- **Commit:** `feat(core-java): primitivas guardian conformes a spec (java 8+)`.

### Oleada 3b — Post-cuántico en los dos cores (§2.10)

- `spec/GHE-1.md` y `spec/PQ-PROFILES.md`, con los vectores de `spec/vectors/pq/` (KAT de NIST más X-Wing).
- En Node y en Java:
  - registro de algoritmos por perfil;
  - GHE-1 (X-Wing y ML-KEM-1024);
  - ML-DSA-65 y SLH-DSA (sign y verify);
  - JWS híbrido (JSON general y el claim `pqs`);
  - claves JWK `AKP`;
  - `GRS1-MLDSA65`;
  - detección de soporte nativo con fallback a la librería.
- **DoD:** vectores PQ en verde en los dos lenguajes. El test cruzado es parte de la DoD: un token híbrido firmado en Node se verifica en Java y viceversa, usando archivos de fixtures.
- **Commit:** `feat(pq): perfiles híbrido y post-cuántico en core node y java`.

### Oleada 4 — auth-server: fundaciones

- NestJS 11 en Node 22, con capas `api → modules → core` + `common`, como el starter: config con Joi y `.env.template`, Prisma con PostgreSQL y Redis opcional.
- **Schema Prisma:** `Tenant`, `User`, `UserCredential`, `IdentitySource`, `IdentitySourceRule`, `Client` (OAuth), `ClientSecret`, `ClientJwk`, `Consumer`, `Source`, `ApiCredential`, `MasterKeyVersion`, `SigningKey`, `Session`, `RefreshToken`, `AuthorizationCode`, `ConsentGrant`, `Role`, `Permission`, `RolePermission`, `UserRole`, `UserPermission`, `TenantMembership`, `MfaFactor`, `OtpChallenge`, `RecoveryCode`, `CaptchaSite`, `CaptchaRedemption`, `CaptchaFailure`, `CaptchaMetricHourly`, `NotificationLog`, `AuditEvent` (hash encadenado) y `MakerCheckerRequest`.
- Ids: `id` interno más `publicId` expuesto.
- Signing keys con rotación **automática** por CronJob y advisory lock, con pre-publicación (`pending` en la JWKS al menos 2 x `JWKS_CACHE_SECONDS` antes de activarse; nunca firma pendiente), JWKS y discovery OIDC.
- Health, OTel, helmet con CSP, CORS por allowlist, throttling global, filtro de errores genérico y auditoría.
- **DoD:** migración init, seed demo (tenant `demo`, admin con permisos, un client SPA y uno M2M) y e2e de discovery y JWKS.
- **Commit:** `feat(auth-server): fundaciones, modelo de datos y claves de firma`.

### Oleada 5 — Grants OAuth 2.1

- Implementar: `authorize` + PKCE S256, consentimiento, `token` (code, client_credentials, refresh con rotación atómica y detección de reuso, token-exchange, jwt-bearer), introspect, revoke, PAR, userinfo, logout y DPoP.
- Autenticación de clientes: `client_secret_basic`/`post`, `private_key_jwt` y `gak1_api_key`.
- Sesión BFF con cookies `__Host-`, CSRF firmado y chequeo de Origin.
- **`login-ui`** (React + Vite, servida detrás del mismo dominio que el auth-server, patrón BFF):
  - pantallas de login, selección de fuente de identidad, MFA y step-up, consentimiento, reset de contraseña, registro y verificación de email, y error genérico;
  - **sin tokens en JS**;
  - CSRF automático;
  - captcha con `guardian-captcha-widget` en login, registro y reset;
  - personalización por tenant (logo, colores y textos) desde `GET /v1/tenants/:slug/branding`;
  - i18n es/en y accesibilidad WCAG 2.1 AA;
  - CSP estricta sin `unsafe-inline`.

  El auth-server redirige a `login-ui` desde `/oauth2/authorize` con un `interaction_id` opaco. La UI nunca ve `client_secret` ni códigos.

- **DoD:** e2e de cada grant, incluidos los negativos: PKCE ausente, `redirect_uri` no registrado, reuso de refresh que revoca la familia, reuso de code y aud incorrecta.
- **Commit(s):** `feat(auth-server): grants oauth 2.1 y sesión bff`.

### Oleada 6 — Usuarios, fuentes de identidad y autorización

- **Pendientes heredados de la oleada 5:**
  - **SSO de navegador:** sesión del auth-server que permite `prompt=none` y `max_age` sin volver a pedir credenciales.
  - **Purga programada** de filas vencidas (`jti_record`, `par_request`, `oauth_interaction`, códigos y refresh vencidos), con advisory lock.
  - Pantallas de `login-ui` para reset, registro y verificación de email.
- Fuente `internal` (registro, verificación de email, login con lockout, reset de contraseña con token de un solo uso, Argon2id y política NIST) más las fuentes `oidc-federation`, `ldap`, `remote-verifier` y `trusted-issuer`.
- JIT con rulesets RE2.
- RBAC/ABAC, tenants y API de administración con permisos en cada ruta.
- **Test anti-BFLA** que recorre todas las rutas.
- Maker-checker opcional.
- **DoD:** e2e por fuente (LDAP y OIDC con mocks: `ldapjs` server en test y un IdP fake con `jose`), más el test anti-BFLA.
- **Commit(s):** `feat(auth-server): fuentes de identidad, rbac/abac y administración`.

### Oleada 7 — M2M, API keys y firma de requests

- **Pendientes heredados de la oleada 6:**
  - `spec/REMOTE-VERIFIER.md` con vectores: contrato y firma GRS-1 de la respuesta del verificador remoto (método y path del pedido más `x-gdn-request-nonce`), para que un integrador Java o Node lo implemente con el SDK. Esto implica paridad en el core Java.
  - Documentar la cookie `__Host-gdn_sso` (SameSite=Lax) en `spec/TOKENS.md`.
- **API Client unificado** (§3): los modos `basic`, `api_key`, `client_credentials` y `signed`, `ClientProfile` con seeds, secreto `gcs1_` con hash HMAC con clave, regeneración con gracia, anti-enumeración, guards y decorators, y endpoints de ciclo de vida.
- Sources/Consumers/credenciales GAK-1 y GAK-1A: alta, rotación con gracia, revocación con push SSE y feed de polling, scopes, IP allowlist y rate limit por credencial.
- GRS-1 en la entrada (guard) y en webhooks salientes.
- Endpoint `credentials/status` para validadores remotos.
- **DoD:** e2e por modo de API Client, incluidos los negativos: IP fuera de la lista, scope faltante, cliente suspendido, perfil que exige IP y modo no permitido; rate limit por cliente; regeneración con y sin gracia. Además, e2e de rotación (generaciones g y g-1 dentro de la gracia; g-1 rechazada después de la gracia) y de revocación (latencia del push < 2 s en test).
- **Commit:** `feat(auth-server): credenciales m2m rotables y firma grs-1`.

### Oleada 8 — MFA, step-up y notificaciones

- TOTP (enrolamiento con QR), OTP por email y SMS, WebAuthn, códigos de recuperación, step-up con `acr`/`amr` (RFC 9470) y política por tenant y rol.
- Proveedores con cadena de failover y circuit breaker (`opossum`), plantillas con i18n (es/en) y ledger.
- **DoD:** unit de failover (el primer proveedor cae y entra el segundo), e2e de login con MFA y step-up.
- **Commit:** `feat(auth-server): mfa, step-up y notificaciones con failover`.

### Oleada 9 — Motor de captcha y gateway

- `ChallengeKind`: pow, arithmetic, riddle, slider y honeypot/timing, con escalera de riesgo por sitio.
- Adapters gateway (Turnstile, hCaptcha y reCAPTCHA) con failover.
- `siteverify` compatible, rotación de sitekey/secreta, proxies de confianza, `frame-ancestors` por sitio y métricas.
- Paquete `@josepanz/guardian-captcha-widget`: web component, adapter React y PoW en Web Workers; valida el origen de `postMessage` contra el sitio.
- **DoD:** unit por tipo de desafío (incluido el rechazo de canje sin verificación), e2e de issue → solve → redeem → siteverify, y reuso rechazado.
- **Commit:** `feat(captcha): motor propio configurable y modo gateway`.

### Oleada 10 — Adapters de consumo

- **Pendientes heredados de la oleada 9:**
  - **Orden de guards:** CSRF y Origin se validan ANTES de consumir el token de captcha, para que un CSRF vencido no queme el captcha. Va con un test e2e.
  - Contador de fallos del captcha en Redis, con fallback en DB, para no golpear la base en ataques.
- **Pendientes heredados de la oleada 7:**
  - GRS-1 con cuerpo crudo para cualquier content-type (multipart y binario), no solo JSON y urlencoded.
  - Modelo `WebhookEndpoint` (URL, secreto o credencial, eventos, estado y reintentos con backoff) para el firmador de webhooks salientes.
- **Node:**
  - **Pipeline único de credenciales** (OCP por registry, sin `if` por tipo): `CredentialExtractor` (lee la credencial del request: Bearer, API key, firma GRS-1, token de captcha) → `CredentialVerifier` (verifica con el core) → `PrincipalResolver` (arma el `Principal`). Un solo `GuardianGuard` recorre el registry de extractores y verificadores; agregar un tipo de credencial es registrar uno nuevo, sin tocar el guard. `anyOf()` y `allOf()` componen sobre ese registry. El mismo diseño vale para Express (middleware) y NestJS (guard).
  - **Subpaths con peers opcionales:** `@josepanz/guardian-nestjs/passport`, `/captcha` y `/mfa` (y su equivalente en express), cada uno con sus dependencias como `peerDependencies` opcionales (`peerDependenciesMeta.optional`): quien no usa Passport no instala `passport`. El paquete raíz no las importa.
  - **Passport:** el adapter es UNA clase genérica, `GuardianPassportStrategy`, que delega en el mismo pipeline (extractor, verifier y resolver); no hay una estrategia por tipo de credencial.
  - `guardian-nestjs`: `GuardianModule.forRoot`, `JwtGuard` con JWKS o introspección, `@RequirePermissions`, `@RequireScopes`, `@RequireAcr`, `ApiKeyGuard`, `GrsSignatureGuard`, `CaptchaGuard`, `anyOf()` y `@CurrentPrincipal`.
  - `guardian-express`: los mismos guards como middlewares.
  - `guardian-client`: estrategias `none|basic|apiKey|bearer|clientCredentials (con caché y refresh)|grs1|composite` sobre `fetch`.
  - `guardian-react`: `GuardianProvider`, refresh single-flight con `navigator.locks` entre pestañas, CSRF automático y `useHasPermission`.
- **Java:**
  - filtros `guardian-servlet-javax` y `-jakarta` (Bearer JWT/JWKS, API key, GRS-1 y permisos);
  - un `AuthenticationProvider` de Spring Security que adapta los mismos verifiers del core (el equivalente Java del pipeline extractor, verifier y resolver);
  - los dos starters de Spring Boot (autoconfig, properties `guardian.*`, integración con Spring Security: `JwtAuthenticationConverter` de permisos a authorities, `@PreAuthorize("hasAuthority('x:y')")`);
  - `guardian-client`.
- **Ejemplos:** los de §1, que funcionan con el auth-server de compose.
- **Guías:** `docs/install-node.md` y `docs/install-java.md`, con snippets de Maven **y** de Gradle para Boot 2 y 3 y Java plano; la configuración de GitHub Packages (`~/.m2/settings.xml`, `~/.gradle/gradle.properties` y `.npmrc`); y una tabla de qué artefacto usar según versión de Java y framework.
- **DoD:** tests de cada adapter. `./gradlew build` y la compilación de los 5 ejemplos Java en JDK 8/17/21.
- **Commit(s):** `feat(adapters): sdk node y java para consumir guardian`.

### Oleada 10b — Verificación remota de credenciales y paridad de adapters

Pendientes que dejó la oleada 10, en Node y Java con paridad:

- **Verificación delegada al auth-server (modo por defecto de los adapters):** `POST /v1/credentials/verify`, autenticado como M2M del resource server, con audiencia y scope `credentials:verify`.
  - Recibe la credencial presentada: API key GAK-1, Basic `gcs1_` o los insumos de GRS-1 (canonical, `kid` y firma; nunca el cuerpo completo si no hace falta).
  - La verifica en el servidor y devuelve el principal con scopes, tenant, estado y `exp` de caché.
  - Es análogo a la introspección (RFC 7662), con caché positiva de 60 s como máximo e invalidación por el feed de revocaciones.
  - Los modos locales (`KeyDeriver` con subárbol GKD-1 delegado, `ClientSecretDirectory`/`ClientSecretRegistry` y `Grs1KeyRegistry`) quedan como opción de baja latencia.
  - Va con spec (`spec/CREDENTIAL-VERIFY.md`), e2e en el server y tests en los 2 lenguajes.
- **Feed de revocaciones por SSE** en los adapters (Node y Java), con polling de respaldo.
- **Prueba de posesión:** verificación de `cnf` (DPoP RFC 9449 y mTLS RFC 8705) en los adapters, en lugar de rechazar los tokens con `cnf`.
- **DRY en React:** el core expone un subpath sin `node:crypto`, apto para navegador (`@josepanz/guardian-core/access`), con la coincidencia de permisos y `acr`. `guardian-react` lo usa y se elimina la copia.
- **Helper BFF:** `@josepanz/guardian-nestjs/bff` y `guardian-express/bff` implementan el endpoint de sesión y refresh (`/v1/session/refresh`) que espera `guardian-react`, sobre `client_credentials`/`refresh_token` contra el auth-server.
- **JDK 18 en `testJdkMatrix`:** lo pidió José explícitamente. Se agrega a los módulos core, client, servlet-jakarta y boot3 según su release.
- Ejemplo de API key GAK-1 en los ejemplos de Spring y de NestJS.
- **DoD:** igual que la oleada 10. Más un e2e que levanta el auth-server en proceso y prueba un resource server Node contra `credentials/verify`.

### Oleada 11 — DevOps

- **Pendientes heredados de la oleada 7:**
  - Tests de integración contra Postgres y Redis reales en la CI (services del job o compose), incluido el push SSE entre 2 réplicas vía Redis pub/sub.
  - Test intermitente: `password-policy.service.spec` falla bajo carga en la suite completa. Revisar timeouts y estado compartido.
  - E2E con navegador real (Playwright) del widget de captcha en iframe y del flujo de login.
  - Deuda de tests: el auth-server carga `@noble`/`jose` en jest mediante transpilación y un `jest.mock("node:module")` (`test/support/noble-esm.ts`). Evaluar migrar el auth-server a vitest o jest con ESM nativo y quitar el hack.
- Todo lo del §7: los workflows de GitHub, GitLab CI, Dockerfiles, compose y kustomize.
- `docs/OPERATIONS.md`: rotación de master key, rotación de signing keys, backup y DR, y runbook de incidente con key filtrada.
- La CI corre `python spec/reference/generate.py --check --require-pq` con las dependencias de `spec/reference/requirements-pq.txt` instaladas, para que la verificación de los vectores post-cuánticos nunca se omita en silencio.
- **DoD:** `actionlint` sin errores, `gitlab-ci-lint` local si está disponible (si no, se valida el YAML), `docker build` OK, `kustomize build` de los 3 overlays OK y `docker compose config` OK.
- **Commit(s):** `ci: pipelines github y gitlab con seguridad y release lockstep`, `build: imágenes optimizadas, compose y kubernetes`.

### Oleada 12 — admin-console y hardening final

- **Pendientes heredados de la oleada 8:**
  - **Autoservicio de cuenta** (en `login-ui`, sección "Mi cuenta"): enrolar y borrar factores, regenerar códigos de recuperación, ver y revocar sesiones, y cambiar la contraseña con step-up. Resuelve el caso del MFA `optional` cuando el usuario todavía no tiene factores.
  - **Passkey como primer factor** (login sin contraseña), habilitable por tenant.
  - **MFA en login federado:** política por fuente de identidad (`trust_idp_amr` | `require_local_mfa`), que hoy asume que el IdP ya hizo el MFA.
- admin-console (React + Vite): tenants, usuarios, roles, clients, consumers y credenciales (secreto una sola vez), master keys, sitios de captcha, proveedores y auditoría.
- Sesión BFF sin tokens en JS.
- Tests e2e con Playwright de los flujos principales.
- `docs/ASVS-MAPPING.md` (L2, requisito → archivo/test), `docs/THREAT-MODEL.md` (STRIDE por componente) y `docs/SECURITY-MODEL.md` (con la tabla del §4).
- **DoD:** lint, build y test completos en verde. `grep` de términos prohibidos vacío. Cobertura con umbral.
- **Commit(s):** `feat(admin-console): consola de administración`, `docs: modelo de seguridad, asvs y threat model`.

### Oleada 13 — Documentación final (Haiku)

- README raíz y uno por paquete, `ARCHITECTURE.md` con diagramas Mermaid, revisión de CONTRIBUTING y verificación de enlaces.
- **Commit:** `docs: documentación final`.

### Cierre (Opus)

- Validar cada oleada contra el código real, no contra el reporte.
- Crear el repo **privado** `github.com/josepanz/guardian` (con confirmación de José), pushear `master`, `develop` y `qa`, configurar rulesets y verificar el primer release `1.0.0`.

### Oleada 14 — Configuración operativa, auditoría de datos y branding (1.1.0)

Todo es compatible hacia atrás: lo que hoy sale de variables de entorno sigue funcionando como valor por defecto. Las ramas son `feature/w14<letra>-<slug>` desde `develop`. Cada sub-oleada mergea a `develop` con `--no-ff` y **no pushea**. Orden estricto: 14a → 14b → 14c → 14d → 14e, porque las cuatro primeras tocan `schema.prisma` y la guía documenta el resultado.

#### 14a — Variables propias, auditoría de datos por trigger y borrado lógico

1. **Variables con prefijo propio.** Pasan a ser `GUARDIAN_DATABASE_URL` y `GUARDIAN_REDIS_URL`, para no chocar con el `DATABASE_URL` del sistema que embebe guardian.
   - `DATABASE_URL` y `REDIS_URL` siguen aceptándose como fallback, con warning de deprecación al arrancar.
   - `schema.prisma` usa `env("GUARDIAN_DATABASE_URL")`.
   - El wrapper de prisma, la imagen `migrate`, compose, k8s, `.env.template`, la CI (GitHub y GitLab) y la documentación exportan la variable nueva.
   - `PrismaClient` recibe `datasourceUrl` desde `AppConfig`.
2. **Auditoría de datos genérica por trigger.** Es una tabla `data_audit_log` y una función `fn_guardian_data_audit()`, `BEFORE INSERT OR UPDATE OR DELETE`. Se aplica a toda tabla que tenga la columna `change_signature`, más un bloque idempotente que re-sincroniza los triggers en migraciones posteriores.
   - **Columnas estándar** en cada tabla de configuración auditada (tenant, user, role, permission, identity_source y sus reglas, client, client_profile, source, consumer, api_client, api_credential, captcha_site, webhook_endpoint, trusted_issuer y las tablas nuevas de 14b y 14c):
     - `created_at`, `created_by`, `last_changed_at`, `last_changed_by` y `changed_reason`;
     - `aud_version`, entero que sube en cada cambio;
     - `checksum`: SHA-256 del JSON canónico de la fila sin las columnas de control;
     - `change_signature`, ver el punto siguiente.
     - La referencia externa es el `public_id`, que ya existe.
   - **Sin secretos en SQL.** Nada de pimienta fija en el trigger.
     - `change_signature = sha256(prev_signature || record_id || checksum || aud_version)`: una cadena por registro, verificable sin clave.
     - La integridad criptográfica se ancla en la cadena `audit_event` existente: un job periódico escribe en ella la cabeza de `data_audit_log` con HMAC de clave derivada de la master key, y un endpoint de verificación recorre las dos cadenas.
   - **Versión sin carrera.** `aud_version = OLD.aud_version + 1` en la propia fila, en vez de un `MAX()+1` sobre la tabla de log.
   - **Contexto por transacción.** El actor, el motivo, el trace id, la IP y el user agent se pasan con `set_config('guardian.actor', …, true)` (y equivalentes) dentro de la transacción. Lo hace una extensión de Prisma o un helper `withAuditContext(tx, ctx, fn)` que usan todas las mutaciones de administración. Sin contexto, el actor queda como `system:<application_name>`.
   - **Redacción.** `old_data` y `new_data` nunca incluyen secretos. Se excluyen las columnas de una tabla `data_audit_redaction (table_name, column_name)`, sembrada por migración, y por convención las que terminan en `_hash`, `_block`, `_encrypted` o empiezan con `secret`.
   - **Append-only.** Un trigger rechaza `UPDATE` y `DELETE` sobre `data_audit_log`. La única excepción es la purga por retención, con `GUARDIAN_DATA_AUDIT_RETENTION_DAYS` (por defecto 365) y un rol de sesión explícito vía `set_config('guardian.purge', 'on', true)`.
   - Se agrega `GET /v1/admin/tenants/:tenantId/data-audit`, filtrable por tabla, registro, actor y rango, con su permiso propio.
3. **Borrado lógico uniforme.** Las entidades de configuración no se borran físicamente: el `DELETE` del API pasa a `status` y `deleted_at`. Aplica a role, permission, identity_source y sus reglas, client_profile, y a las que ya lo hacían.
   - Los índices únicos pasan a parciales (`WHERE deleted_at IS NULL`), para reutilizar nombres.
   - Los listados excluyen lo borrado por defecto. Con `?includeDeleted=true` se ve todo, bajo un permiso de auditoría.
   - Activar e inactivar es posible en todas las entidades con `PATCH status` (`active` | `disabled`).
   - `POST …/:id/restore` para users, roles y clientes.
   - Las tablas de vínculo (role_permission, user_role, membership) siguen con borrado físico, pero el trigger lo registra.
   - Permissions gana `PATCH` (descripción) y borrado lógico; si el permiso está asignado, el borrado da 409.

- **DoD.**
  - Tests de integración contra Postgres real: el trigger, la redacción, el rechazo de `UPDATE`/`DELETE` en el log y la cadena verificable.
  - Tests unitarios del fallback de variables.
  - Lint, build y test en verde.
- **Commits.**
  - `feat(auth-server): variables GUARDIAN_DATABASE_URL y GUARDIAN_REDIS_URL`
  - `feat(auth-server): auditoría de datos por trigger`
  - `feat(auth-server): borrado lógico uniforme`

#### 14b — Política de login, proveedores de notificación y branding por API

1. **Política de fallos y bloqueos.**
   - **Por tenant:** `loginPolicy` con `maxFailedAttempts`, `lockoutSeconds` y `lockoutMaxSeconds`.
   - **De plataforma:** una tabla `platform_setting` con clave/valor JSON y columnas estándar de 14a. Guarda la política por IP (`ipMaxFailedAttempts`, `ipLockoutSeconds` e `ipLockoutMaxSeconds`).
   - Los valores efectivos salen de la base y, si no hay, de la variable de entorno. Se validan dentro de los mismos rangos del `env.schema`.
   - **Caché:** TTL corto e invalidación en el cambio, compartida por Redis si está.
   - **Endpoints:** `GET/PUT /v1/admin/tenants/:tenantId/login-policy` y `GET/PUT /v1/admin/platform/login-policy`, con permiso de plataforma.
2. **Proveedores de notificación en base.**
   - **Tabla `notification_provider`:** canal `sms`|`email`, tipo `twilio`|`infobip`|`aws-sns`|`ses`|`sendgrid`|`smtp`, nombre, prioridad, estado, `settings` JSON no secreto, `secret_block` y columnas estándar.
   - **Secretos.** `secret_block` es un bloque GKB-1 con la master key. Los secretos son de solo escritura: el API devuelve `secretConfigured: true`, nunca el valor.
   - **Cadena por canal:** los proveedores activos de la base, por prioridad. Si no hay ninguno, la de `NOTIFY_*` de entorno, para compatibilidad. Fallo cerrado en producción igual que hoy.
   - **Endpoints:**
     - CRUD;
     - `POST …/:id/test`, que envía a un destinatario indicado, con límite de frecuencia y auditado;
     - `PATCH status`.
   - Crear o cambiar secretos pasa por maker-checker si el tenant de plataforma lo tiene activo.
   - El `GET` existente de proveedores se amplía.
3. **Branding por API.**
   - **Tenant:** `GET/PUT /v1/admin/tenants/:tenantId/branding`.
   - **Plataforma**, para la admin-console: `PUT /v1/admin/platform/branding` y `GET /v1/platform/branding`, que es público y de solo lectura.
   - **Tokens:**
     - `logoUrl` y `faviconUrl`, solo https;
     - paleta `light` y `dark` con `primary`, `accent`, `bg`, `surface`, `text`, `muted` y `danger` (hex `#RRGGBB`), y contraste AA validado para texto sobre `bg` y `surface`, con 422 si no cumple;
     - `colorScheme` `light`|`dark`|`auto`;
     - `radius` entre 0 y 24 px;
     - `fontFamily` con caracteres seguros;
     - `fontCssUrl`, https y con origen dentro de `GUARDIAN_BRANDING_FONT_ORIGINS`;
     - los `texts` por idioma actuales.
   - La proyección pública de `branding.service` se extiende con whitelist y validación.
   - **Más tokens:** `spacing` (escala 0.75–1.5), `shadow` (`none`|`sm`|`md`), `buttonStyle` (`solid`|`outline`), `logoPosition` (`top`|`left`).
   - **Overrides por pantalla:** `screens.<screenId>` con un subconjunto de tokens y `texts`, que se mezclan sobre el global.
     - `screenId` sale de un catálogo cerrado y versionado (`SCREEN_IDS`).
     - login-ui: `login`, `mfa`, `passkey`, `recovery`, `consent`, `account`, `error`, `logout`.
     - admin-console: un id por página.
     - `captcha-widget`.
     - `email` y `sms`, para las plantillas.
   - **Textos de notificación** por tenant e idioma: asunto, encabezado y pie del email, y prefijo del SMS. Siempre se escapan; los códigos y enlaces los arma el servidor, nunca el tenant.
4. **Eventos de seguridad enriquecidos** (`audit_event`, sin romper la cadena):
   - catálogo cerrado `AUDIT_CODES` (login ok/fallido/bloqueado, MFA, tokens, revocaciones, credenciales, master key, maker-checker, cambios de configuración...);
   - `name` y `description` legibles e i18n (es/en), generados por código desde una plantilla, nunca con texto libre del usuario;
   - `detail` tipado por código (schema por código, validado), sin secretos ni PII sin enmascarar;
   - `trace_id` para unirlos con `data_audit_log`.
   - Los campos nuevos entran en el hash de los eventos nuevos (versión de canonicalización `v2`); los viejos verifican igual.
   - `GET /v1/admin/tenants/:tenantId/audit` gana filtros por código, actor, rango y `traceId`, e incluye los cambios de datos asociados (vista unificada).
5. **Pendientes de 14a:** `includeDeleted` y `restore` también para tenants, consumers, sources M2M y captcha-sites.

- **DoD.**
  - Tests unitarios y de integración de:
    - la precedencia base → entorno y la invalidación de caché;
    - que no haya fuga de secretos en las respuestas ni en el log de auditoría;
    - la validación de contraste y la allowlist de fuentes;
    - los overrides por pantalla;
    - el escape de los textos de notificación;
    - la cadena con eventos v1 y v2 mezclados.
  - Lint, build y test en verde.
- **Commits:** `feat(auth-server): política de login configurable`, `feat(auth-server): proveedores de notificación configurables`, `feat(auth-server): branding por api`, `feat(auth-server): eventos de seguridad con catálogo`.

#### 14c — Master key versionada en base (cifrado de sobre)

- **Proveedor nuevo `MASTER_KEY_PROVIDER=db`.** Los providers `env`, `file` y `pkcs11` siguen intactos.
  - Las ROOT se generan con CSPRNG (32 bytes) y se guardan en `master_key_version.wrapped_root`, cifradas con AES-256-GCM con AAD `guardian:root:v<n>`.
  - La clave de cifrado es la **KEK**, que nunca está en la base. Sale de las fuentes actuales:
    - `GUARDIAN_KEK_V<n>`, solo fuera de producción salvo `MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`;
    - `GUARDIAN_KEK_FILES`;
    - PKCS#11.
  - Cada fila guarda el KCV de la ROOT y la versión de KEK usada.
  - **Arranque:** se descifra y se verifica el KCV. Si alguno falla, el arranque falla cerrado.
  - **Base vacía:** si no hay ninguna versión, se crea la v1 solo si `GUARDIAN_MASTER_KEY_BOOTSTRAP=true`. Si no, falla.
- **Endpoints**, todos con maker-checker obligatorio, step-up MFA y auditoría, y sin devolver nunca material:
  - `POST /v1/admin/master-keys` rota: crea una versión `pending`, que pasa a `active` al aprobarse;
  - `POST /v1/admin/master-keys/:version/retire` dispara el job de re-cifrado existente;
  - `POST /v1/admin/master-keys/verify` ya existe.
- **Rotación de KEK:** un comando CLI `guardian-kek-rewrap` re-cifra todas las ROOT con la KEK nueva, en una sola transacción.
- **Documentación:**
  - `docs/SECURITY-MODEL.md`, con la jerarquía KEK → ROOT → claves derivadas GKD-1 y por qué la KEK no va en base;
  - `docs/install-*`;
  - una guía de migración de `env` a `db`.
- **Paridad:** no hay algoritmo nuevo (AES-256-GCM y HKDF), así que no hace falta tocar `spec/` ni Java. Si se agrega un formato de bloque, va a `spec/` con vectores.
- **DoD.**
  - Tests de rotación completa: pending → aprobación → active → retire → re-cifrado.
  - Tests de KEK incorrecta (falla cerrado), de rewrap de KEK y de ausencia de material en respuestas y logs.
  - Lint, build y test en verde.
- **Commit:** `feat(auth-server): master key versionada en base con kek externa`.

#### 14d — admin-console y login-ui

1. **Pantallas nuevas en la admin-console:**
   - política de login, por tenant y de plataforma;
   - proveedores de notificación: CRUD, prueba de envío y secretos de solo escritura;
   - master keys: rotar y retirar con el flujo maker-checker, y verificar;
   - branding de tenant y de plataforma, con vista previa en vivo;
   - auditoría de datos, con el diff antes/después;
   - en los listados, activar, inactivar y restaurar, y el filtro "incluir eliminados".
2. **Branding aplicado en las dos apps.**
   - La admin-console usa el de plataforma; login-ui, el del tenant.
   - Se aplican todos los tokens vía CSSOM (`style.setProperty`), con modo oscuro por `prefers-color-scheme` en `auto`, favicon, radios, y fuente por `<link rel=stylesheet>` solo si su origen está permitido.
   - Sin estilos en línea: la CSP sigue siendo estricta.
3. **Personalización sin reconstruir la imagen.**
   - Las dos imágenes nginx sirven `/theme/custom.css` (vacío por defecto), cargado después de `styles.css`, que se reemplaza montando un volumen o un ConfigMap.
   - La CSP se arma al arrancar el contenedor con plantillas de nginx (`envsubst`): `GUARDIAN_CSP_FONT_ORIGINS` y `GUARDIAN_CSP_STYLE_ORIGINS` se suman a `font-src` y `style-src`, e `img-src` deja de aceptar cualquier `https:` y pasa a `GUARDIAN_CSP_IMG_ORIGINS`.
   - Ejemplos en compose y en k8s (ConfigMap) y documentación en los README de cada app.
4. **Personalización por pantalla.**
   - Cada pantalla marca su raíz con `data-gd-screen="<screenId>"` y usa clases estables con prefijo `gd-`. El catálogo de pantallas, clases y variables CSS es API pública documentada y versionada en `docs/THEMING.md`.
   - Los overrides `screens.<screenId>` de la API se aplican en esa pantalla.
   - El `custom.css` montado puede apuntar a una pantalla, por ejemplo `[data-gd-screen="login"] .gd-button`.
   - El widget de captcha acepta los mismos tokens por atributos validados (`theme`, `primary`, `radius`) y en modo headless expone solo la lógica (`@josepanz/guardian-captcha-widget/headless`) para UIs propias.
   - En `@josepanz/guardian-react` hay hooks headless de las pantallas (`useLogin`, `useMfa`, `usePasskey`, `useAccount`), para quien quiera su propia UI completa sin las apps.
   - Las plantillas de email aplican `screens.email`: logo, colores y textos escapados, en HTML con estilos en línea, que en email está permitido.
5. **Pantallas de eventos:** la auditoría unificada (eventos más diff de datos) con filtros por código, actor, rango y trace.

- **DoD.**
  - Tests de componentes de cada pantalla y tests de `applyBranding` (tokens, oscuro, favicon y fuente rechazada fuera de la allowlist).
  - Tests de la CSP generada.
  - Build de las imágenes y humo de compose con `custom.css` montado.
  - Lint, build y test en verde.
- **Commits:** `feat(admin-console): configuración operativa y branding`, `feat(login-ui): tokens de branding y modo oscuro`, `feat(deploy): tema montable y csp por entorno`.

#### 14e — Documentación de uso completa y guía PDF

- **Destino:** `docs/guide/`, en markdown con diagramas Mermaid, claro y específico, en español. Se enlaza desde el README.
- **Contenido:**
  1. `00-indice.md`: mapa de qué usar, cuándo y dónde. Árbol de decisión en Mermaid: "¿necesito servidor de identidad, solo validar tokens, M2M, captcha...?".
  2. **Instalación por ambiente:** local con compose, Docker suelto y Kubernetes (kustomize dev/qa/prod), con Postgres y Redis gestionados, migraciones, primer arranque, bootstrap de la master key `env`/`file`/`pkcs11`/`db` y checklist de producción.
  3. **Configuración:** tabla de **todas** las variables de entorno (nombre, default, rango, efecto, ambiente) y qué se puede configurar por panel/API en vez de entorno.
  4. **auth-server:**
     - cada endpoint (método, ruta, permiso, request y respuesta de ejemplo, errores);
     - flujos con diagramas de secuencia: authorization code + PKCE, BFF, client credentials, token exchange, federación, MFA SMS/email/TOTP/passkey, step-up, M2M GAK/GRS, captcha, maker-checker, rotación de master key, auditoría.
  5. **Cada pantalla:** login-ui y admin-console, con qué hace, permisos, `screenId`, textos y tokens personalizables, y ejemplos de `custom.css`.
  6. **Theming:** tokens, overrides por pantalla, modo oscuro, fuentes, CSP por entorno, `custom.css` montado (compose y ConfigMap) y límites de seguridad.
  7. **Cada librería Node** (core, nestjs, express, client, captcha-widget, react): cuándo usarla, instalación desde GitHub Packages (`.npmrc`), opciones y un ejemplo completo de implementación de punta a punta.
  8. **Cada librería Java** (core, servlet javax/jakarta, client, starters Spring Boot 2.7/3.x): Maven y Gradle con credenciales de GitHub Packages, propiedades, y ejemplo completo por stack (Spring Boot 2.7 con Java 8/11, Spring Boot 3 con 17/21, servlet puro).
  9. **Casos completos paso a paso:**
     - SPA React con BFF;
     - API NestJS protegida;
     - API Express;
     - microservicio Spring Boot que consume y expone M2M;
     - captcha propio en un formulario;
     - federación con un IdP externo;
     - perfil post-cuántico híbrido.
  10. **Modos de integración**, con árbol de decisión en Mermaid y ejemplo completo Node y Java de cada uno:
      - todo en guardian;
      - usuarios en el sistema propio vía `remote_verifier`, `ldap` u `oidc_federation`, con reglas que traducen atributos a roles o claims;
      - IdP propio vía `trusted_issuer` + token exchange;
      - solo librerías, sin auth-server: firma y verificación de tokens, GKD, GAK, GRS, BFF, CSRF, captcha y PQ, con usuarios y roles 100% propios.
  11. **Base de datos:**
      - base propia;
      - misma base con esquema propio (`?schema=guardian`, la recomendada para compartir servidor);
      - mismo esquema (desaconsejado, por choque de nombres);
      - usuario de base dedicado con permisos mínimos y comandos de migración.
      - Se agrega un test de integración que corre migraciones y la suite contra `?schema=guardian`.
  12. **Operación:** monitoreo, rotaciones (master key, KEK, firmas, credenciales), auditoría y verificación de cadenas, retención, backups y troubleshooting.
  13. **Migración 1.0 → 1.1.**
- **PDF:** `scripts/build-guide-pdf.mjs` convierte `docs/guide/*.md` en `docs/guide/guardian-guia-de-implementacion.pdf`. Usa Playwright Chromium (devDependency existente) con los Mermaid renderizados, índice, numeración y estilos de impresión. El PDF se commitea, y un job de CI verifica que se regenera sin error.
- **Verificación:**
  - Los ejemplos de código salen de `examples/` o se compilan/ejecutan en un test (`docs-examples`), para que no queden desactualizados.
  - `scripts/check-links.mjs` en verde.
- **Commit:** `docs: guía de implementación completa y pdf`.

#### 14f — Cierre de brechas detectadas por la guía

Lo que la guía documentó como "no existe" y que el alcance de guardian promete. Va en la rama `feature/w14f-gaps`, apilada sobre 14e.

1. **Administración completa por API y panel**, con columnas estándar, borrado lógico, restore, auditoría y permisos propios:
   - clientes OAuth: CRUD; secretos y JWKS rotables, mostrados una sola vez; redirect URIs con validación estricta; grants permitidos; perfil criptográfico;
   - trusted issuers, para token exchange;
   - webhooks, con secreto de firma rotable;
   - signing keys: listar, rotar con pre-publicación en la JWKS, y retirar;
   - purga bajo demanda, que dispara la tarea existente y queda auditada;
   - política maker-checker por tenant: `GET/PUT`, con qué acciones requieren doble control;
   - `GET /v1/admin/platform/branding`.
2. **Mapeo de atributos a roles y claims** en las fuentes de identidad: reglas `map` con field/operator/pattern (RE2) → asignar rol o agregar claim (allowlist de nombres de claim), evaluadas en el JIT y en cada login. Se resincronizan y quedan auditadas.
3. **Perfiles criptográficos de tokens en el auth-server** (§2.10): `classic` (ES256/EdDSA/RS256), `hybrid` (JWS JSON general con ES256 + ML-DSA-65, claim `pqs`) y `pq` (ML-DSA-65), configurables por tenant y por cliente.
   - Signing keys ML-DSA en GKB-1.
   - La JWKS publica las claves PQ con el formato de la spec.
   - La introspección y los adapters Node y Java ya verifican: test cruzado con un token emitido por el servidor.
4. **Device authorization grant** (RFC 8628): `/oauth2/device_authorization`, pantalla `device` en login-ui (screenId nuevo), polling con `slow_down` y límites de frecuencia.
5. **Seed ejecutable en las imágenes:** CLI `guardian-seed`, idempotente, que crea el tenant de plataforma y el primer admin desde variables o archivo, y lo exige con confirmación en producción. Se agrega a compose y k8s como Job opcional.
6. **PKCS#11** (ROOT y KEK) sigue fuera de alcance por decisión del dueño: se documenta como roadmap, con el `NotImplemented` explícito y un error de arranque claro.

- **DoD.**
  - Pantallas de admin-console para cada punto 1.
  - Tests unitarios, e2e y de integración contra Postgres.
  - Vectores o tests cruzados Node↔Java para los tokens híbrido y PQ.
  - Guía (`docs/guide/`) y PDF regenerados con todo lo nuevo.
  - Lint, build y test en verde, Gradle incluido.
- **Commits:**
  - `feat(auth-server): administración de clientes oauth, issuers, webhooks, claves y purga`
  - `feat(auth-server): mapeo de atributos a roles y claims`
  - `feat(auth-server): perfiles de firma clásico, híbrido y pq`
  - `feat(auth-server): device authorization grant`
  - `feat(deploy): seed ejecutable`
  - `feat(admin-console): pantallas de administración restantes`
  - `docs: guía actualizada`

#### Cierre 14 (Opus)

- Validar contra el código y la CI, y actualizar los docs (ARCHITECTURE, SECURITY-MODEL, ASVS, THREAT-MODEL y guía de migración 1.0 → 1.1).
- Promover develop → qa → master con el repo público temporalmente, verificar el release 1.1.0 y volverlo a privado.

---

## 9. Estado

- [x] Oleada 0 — bootstrap, gobierno y capa para agentes
- [x] Oleada 1 — spec y vectores
- [x] Oleada 2 — core Node
- [x] Oleada 3 — core Java
- [x] Oleada 3b — post-cuántico (híbrido y PQ)
- [x] Oleada 4 — auth-server: fundaciones
- [x] Oleada 5 — grants OAuth 2.1
- [x] Oleada 6 — identidad y autorización
- [x] Oleada 7 — M2M y GRS-1
- [x] Oleada 8 — MFA y notificaciones
- [x] Oleada 9 — captcha
- [x] Oleada 10 — adapters Node y Java
- [x] Oleada 10b — verificación remota de credenciales y paridad
- [x] Oleada 11 — DevOps (Trivy: excepción temporal de la base distroless, vence 2027-01-15)
- [x] Oleada 12 — admin-console y hardening
- [x] Oleada 13 — docs (Haiku)
- [x] Cierre (Opus) — release 1.0.0 publicado, rulesets activos
- [x] Oleada 14a — variables propias, auditoría de datos por trigger y borrado lógico
- [x] Oleada 14b — política de login, proveedores de notificación y branding por API
- [x] Oleada 14c — master key versionada en base (KEK externa)
- [x] Oleada 14d — admin-console, login-ui, tema montable y personalización por pantalla
- [x] Oleada 14e — guía de implementación completa y PDF (el capítulo de librerías Java, `08-librerias-java.md`, lo aporta otra rama)
- [x] Oleada 14f — cierre de brechas: administración restante, mapeo de roles, perfiles de firma PQ, device grant y seed
- [x] Cierre 14 (Opus) — release 1.1.0 publicado (npm, Maven, imágenes), promovido a qa y master, guía y PDF en docs/guide

Orden y paralelismo:

- 0 → 1 → (2 ∥ 3) → 3b → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11 → 12 → 13.
- Las oleadas 2 y 3 pueden correr en sesiones paralelas porque no comparten archivos.
- La 11 puede adelantarse después de la 4 si hace falta CI temprana.

---

## 10. Prompt para copiar y pegar (sesión nueva, `/model sonnet`)

```
Ejecutá la Oleada <N> de C:\workspace\guardian\docs\WORKPLAN.md.
Leé primero las secciones §0, §1, §2 (si la oleada toca algoritmos), §5 y la sección de la Oleada <N>; no leas el resto salvo que lo necesites.
No leas ningún otro repo de C:\workspace. Rama: feature/w<N>-<slug> desde develop.
Cumplí la DoD, commiteá según el plan (sin trailers ni referencias a IA), marcá la casilla en §9, mergeá a develop con --no-ff si la oleada lo indica y pará.
Respondé con el reporte del §5.12.
```

---

## Oleada 15 — Paridad con el ecosistema (rama `feat/w15-paridad`)

- [x] 15a — **Reglas de email como servicio.** Modelo `EmailRuleset`/`EmailRule` con migración `20261225000000_email_rules` (índice único parcial, límites, permisos `email-rules:*` repartidos a los `admin` existentes); evaluador puro que comparte el matcher de JIT (`rule-matcher.ts` exporta `regexMatches`); API de administración (rulesets y reglas con borrado lógico y restore, probar con traza y regla borrador, validar patrón, importar CSV o desde otro ruleset con dry run y todo-o-nada, exportar CSV con protección contra inyección de fórmulas, copiar, cambio de modo con `invertEffects`, detección de reglas sin efecto); `POST /v1/email-rules/evaluate` para API Clients (scope `email-rules:evaluate`, aislamiento por tenant, `version` y `cacheTtl`); códigos de auditoría `EMAIL_RULESET_CHANGED`, `EMAIL_RULES_CHANGED`, `EMAIL_RULES_IMPORTED` (es/en/pt); pantalla `admin-email-rules` en la consola (es/en/pt; catálogo de pantallas v4); cliente Node (`EmailRulesClient` en core, `createEmailRulesClient` en client, `@CheckEmail` en nestjs y `emailRules` en express) y cliente Java (`EmailRulesClient` en `guardian-core`, bean `guardian.email-rules.*` en los starters de Boot 2 y 3). Docs: 03, 04a, 04b (sección 21), 06, 08, 09 (9.6.1) y 11 (11.8).
- [x] 15b — **Captcha: casilla, señales, modos del widget, eventos, analytics y kill switch.** Todo vive en `CaptchaSite.config` (sin columnas nuevas en `captcha_site`): `interaction` (`clickMode` never/always/risk, `riskThreshold`), pesos `scoring.*` (webdriver, clickSkipped, clickTooFast, noPointerMoves, solveTooFast), `widget.mode`, `onSuspended` reject/bypass; validadas por `site-config.ts`, editables por PATCH (ETag/If-Match, keepAnswers intactos) y por `guardian-seed captchaSites` (test agregado). `issue` responde `interaction: click|auto` (claim en el desafío firmado, UA y Accept-Language solo para decidir); `redeem` exige `interacted` con claim y suma las señales validadas por rango (nunca confía en el cliente para el timing). Widget: casilla accesible (`role=checkbox`, `aria-checked/busy`, Espacio/Enter, `:focus-visible` por CSSOM, es/en/pt), modos `managed|non_interactive|invisible`, opciones `appearance`, `execution`, `retry/retryInterval`, `refreshExpired`, `size`, `responseFieldName`, API `render/reset/remove/getResponse/execute/isExpired`, `ref` en React y atributos en el web component; modo Turnstile intacto. Log `captcha_event` (migración `20261226000000_captcha_events_metrics_dims`) con buffer en memoria (2 s o 200 eventos, tope 5000; pérdida acotada documentada), `ipH` y buckets de navegador/SO, retención `CAPTCHA_EVENTS_RETENTION_DAYS` en la purga, `GET .../events` (filtros, cursor, `sameIpAs`, permiso `captcha:read`). Métricas con dimensiones `browser`, `os`, `action`, `hostname` (cardinalidad acotada) y `escalated`, con filtros en `GET .../metrics`. `onSuspended: bypass` auditado (`CAPTCHA_BYPASS_CHANGED`, es/en/pt) y advertido en el panel. Panel: pestañas Configuración / Eventos / Analytics / Integración (snippets solo React, Next.js, NestJS y Java, con botón copiar). Docs: 03, 04a, 04b (8 y 8.2), 05, 06, 07, 09 (9.7) y 12.
  - Recortes explícitos: (1) sin límite adicional por sitio+ipH: el throttler propio por IP de `issue`/`solve`/`redeem`/`siteverify` ya los cubre (verificado), más la escalera de riesgo; (2) `cData` se acepta en el widget por compatibilidad pero no viaja en el token (GCT-1 tiene campos fijos; `cdata` de `siteverify` sigue vacío); (3) los eventos de `siteverify` no tienen UA del usuario (llamada del backend): `browser`/`os` quedan `other`; (4) el evento `solved` se emite al canjear el ticket (ahí llegan las señales) mientras la métrica `solved` cuenta al emitirlo.
- [x] 15c — **Consola: tutoriales guiados, ayudas, exportar CSV y duplicar rol.** Tours accesibles propios (`tour/Tour.tsx`, sin dependencias: overlay + popover anclado a `data-tour`, `Esc`/`←`/`→`/`Enter`, foco gestionado, pasos omitidos si falta el elemento, `Esc` en captura sin cerrar diálogos, un tour activo a la vez, posición por CSSOM sin estilos en línea) en Captcha (lista, configuración, eventos, analytics, integración), Reglas de email (lista, detalle, importar), Clients, Consumers/fuentes M2M, Master keys, Usuarios y Roles; arranque solo la primera vez (flags booleanos en `gd-admin-tours:v1`, único módulo nuevo exceptuado en la guarda estática, con test que fija la lista) y botón "Ver tutorial". `InfoTip` (botón "i" disclosure) con `help` en `Field`/`Area`/`Select`/`Check`. Exportar CSV (sin xlsx) en Usuarios, Roles, Clients, Auditoría y Auditoría de datos: lo filtrado, páginas por cursor con tope de 10.000 filas y aviso, BOM UTF-8, protección contra fórmulas, sin secretos ni hashes (sin hash de cadena ni antes/después). "Duplicar" rol (precarga "Copia de X" con permisos; no para roles de sistema). Todo es/en/pt. Docs: 06 (6.2.1), 07 y `THEMING.md` (clases `gd-tour-*`, `gd-infotip*`, `gd-label-row`).
  - Recortes explícitos: (1) no hay pantalla de Permisos en la consola, así que no hay export de permisos aparte (van en el CSV de Roles); (2) no se agregó tour a Tenants, Auditoría, Webhooks, OAuth clients ni al resto de pantallas; (3) la regla de "no cerrar diálogos" se implementa como `Esc` sin propagación y sin auto-arranque sobre un diálogo abierto (la consola no tiene diálogos modales propios hoy).
- [x] 15d — **Avisos de cuenta no bloqueantes.** `PASSWORD_EXPIRY_WARNING_DAYS` (default 0, 0 a 365, solo con `PASSWORD_MAX_AGE_DAYS` > 0; el arranque advierte si está configurada sin vencimiento). Tras una autenticación **exitosa** (contraseña, segundo factor, passkey o federación; no en SSO ni step-up) el login devuelve `next: "notice"` si la contraseña local vence en N días o menos o falta el nombre; login-ui muestra `/notice` (`role=status`) con "Cambiar ahora", "Completar mi nombre" y "Más tarde", que continúa el flujo OAuth; `GET /v1/interactions/:id/notices` responde 404 antes de autenticar. `GET /v1/me` expone `passwordExpiresAt`, `passwordDaysRemaining`, `passwordExpiryWarning` y `missingName`; "Mi cuenta" muestra los banners y permite editar el nombre con `PATCH /v1/me` (validación de largo y caracteres, normalización NFC, auditado como `me.profile.update`, email no editable). Los usuarios externos no aplican al vencimiento. El nombre de las cuentas JIT lo aporta el IdP solo al crear la cuenta (no se re-sincroniza), así que lo editado se conserva: documentado. Docs: 03 (3.7), 04a (6 y 8), 05 (5.3, mermaid), 06.
  - Recortes explícitos: sin bloqueo en dos etapas ni campos obligatorios configurables (decisión de José); la fecha de vencimiento se formatea en el idioma activo (no por zona horaria del tenant).
- [x] 15e — **Librerías Node y Java: modo `off | shadow | enforce` y clientes permitidos por ruta.** Core Node (`access/mode.ts`): `GuardianMode`, `parseGuardianMode` (vacío = `enforce`, inválido lanza), `checkAccess`/`checkCaptcha`, `parseAllowedClients`, `GuardianLogEvent` (sin secretos: `check`, `result`, `reason`, `status`, `route` sin query, `credentialType`, `clientId`, `kid`) y log por defecto JSON en stderr. `shadow` verifica y registra pero nunca rechaza (ni por un error inesperado), expone el principal si la verificación pasó; `off` no verifica ni expone principal. NestJS: `GuardianModule.forRoot({ mode, log })`, `@AccessMode()` (método > clase > módulo), `@AllowedClients(...)` (método reemplaza a clase; sin argumentos = nadie; entradas inválidas lanzan al decorar), `@OptionalPrincipal()`, `GuardianCaptchaModule.forRoot({ mode, log })`. Express: `createGuardian({ mode, log })`, `g.with({ mode, allowedClients })`, `captcha({ mode, log })`. Java: `core.mode` (`GuardianMode`, `GuardianEvent`, `GuardianEventLog` con `java.util.logging` por defecto, `AllowedClients`); filtro servlet `javax`/`jakarta` con `mode`, `mode(patrón, modo)`, `allowClients(patrón, lista)` y `eventLog`; starters Boot 2/3 con `guardian.mode`, `guardian.captcha.mode` y `guardian.email-rules.mode` (hereda el global si no se fija; default sigue siendo `enforce`), `@GuardianAllowedClients` (método > clase), filtro de autenticación, `guardianAuthz`, `@RequireStepUp` y `@RequireCaptcha` con modo, y bean `GuardianEventLog` reemplazable. Allowlist: solo pasa una identidad de máquina (`sub == client_id`) con `clientId` en la lista; enforce responde 403 genérico, shadow registra y deja pasar. Sin configurar nada el comportamiento es idéntico al anterior. Docs: 08 (`#modos-java`, propiedades y builder), 09 (9.6.2), 10 (10.7 con mermaid de migración `off → shadow → enforce`) y 12 (logs).
  - Recortes explícitos: (1) sin métricas/contadores propios (no había mecanismo previo): los eventos salen por `log`/`GuardianEventLog` y el consumidor cuenta; (2) en Spring no hay modo por ruta (el filtro corre antes de resolver el handler); solo el filtro servlet lo admite por patrón; (3) en Spring `shadow`/`off` las expresiones nativas (`hasAuthority`, `isAuthenticated()`) siguen aplicándose, solo `@guardianAuthz` es observable; si la aplicación define su propia `SecurityFilterChain` debe condicionar `authenticated()` al modo; (4) el captcha de Spring y las reglas de email heredan `guardian.mode`, no hay `@AccessMode` equivalente por handler en Java; (5) sin variables nuevas del auth-server: el capítulo 03 no cambia (las librerías no leen `process.env`; las propiedades de Spring están en 08); (6) el servidor (auth-server) no se tocó.

## Oleada 16 — Reglas de email, captcha y avisos (rama `feat/w16-reglas-captcha`)

- [x] 16a — **Reglas de email: alias, motivo, dueños y flujos propios.** Migración aditiva `20261227000000_email_rules_alias_owners` (enum `email_alias_policy`; `email_ruleset.alias_policy` default `allow`, `email_ruleset.owner_clients TEXT[]` default `{}` con tope 20, `email_rule.reason` hasta 255; todo con default o nulo: los rulesets existentes no cambian de comportamiento). (1) **Política de alias** `aliasPolicy` `deny|allow` por ruleset: con `deny`, un email con `+` en la parte local se rechaza con `reason: "alias-not-allowed"` antes de evaluar reglas; forma canónica = parte local sin `+etiqueta` (sin tocar puntos) + dominio normalizado; cada regla de `target: email` se compara contra el original y el canónico (match si coincide cualquiera; `not_equals` exige que ninguno coincida). `evaluate` agrega `matchedBy` (`alias-policy|rule|default|malformed|ruleset-suspended`), `normalizedEmail` y `canonicalEmail` y conserva `reason`. (2) **Motivo por regla** (`reason`, API, panel, CSV como última columna opcional y tolerante al importar, traza de probar). (3) **Dueños** `ownerClients` (clientIds de API Clients del tenant, máx 20; vacío = como hoy; con valor, evaluar desde otro cliente es el mismo 404 genérico; se valida al guardar). (4) **Flujos propios** (`Tenant.settings.emailRules`, `GET/PUT .../email-rules-flows`): `register` (auto-registro público: en `enforce`, 202 uniforme sin crear ni notificar) y `adminCreate` (alta por la API de administración: 422 `EMAIL_NOT_ALLOWED`), con modos `off|shadow|enforce`, evaluador interno, ruleset inexistente o error = fallo cerrado en `enforce`, y auditoría `EMAIL_RULES_FLOW_BLOCKED`, `EMAIL_RULES_FLOW_SHADOW`, `EMAIL_RULES_FLOW_CONFIG_ERROR`, `EMAIL_RULES_FLOWS_CHANGED` (es/en/pt) con `emailHash` (HMAC con clave truncado), nunca el email. (5) Clientes Node (`core`, reexportado en `client`, `nestjs`, `express`) y Java (`guardian-core`): `matchedBy`, `canonicalEmail` y `alias-not-allowed`, opcionales. (6) Panel: política de alias en alta y detalle, multi-selección de dueños, motivo en el formulario/tabla/traza, `matchedBy` y forma canónica al probar, y tarjeta de flujos propios (es/en/pt). Docs: 04a, 04b (21 y 21.1), 06, 08, 09, 11 (11.9) y 12.
  - Recortes explícitos: (1) **no hay flujo `invite`**: guardian no tiene invitaciones por email (la membresía se agrega a usuarios existentes); enviar `invite` es 400; (2) JIT no se tocó (ya tiene reglas por fuente); (3) los dueños se listan por el `clientId` del **API Client** (un cliente `client_credentials` se autentica como el API Client asociado), no hay lista aparte de OAuth clients; (4) el `PUT` de flujos no exige step-up (solo `email-rules:write`) y el starter de Boot 2/3 no recibió tests nuevos (solo reexponen el tipo del core); (5) sin variables de entorno nuevas (el capítulo 03 no cambia).
- [x] 16b — **Captcha: validación del proveedor, failover endurecido, métricas, gracia, límite por sitio y datos del cliente.** Migración aditiva `20261228000000_captcha_gateway_metrics_client_data` (`captcha_metric_hourly.provider` y `.level` con default `other` y en la clave primaria; `captcha_event.ip` y `.user_agent` nulos con índice `(site_id, ip)`; sin columnas nuevas en `captcha_site`: todo vive en `config` validado). (1) **Gateway**: además de `success`, se exige `hostname` (el host firmado, permitido con el mismo comodín, o el del propio servidor donde corre el iframe del widget), `action` fija `guardian-captcha` y `cdata` = id del desafío cuando el proveedor los devuelve, y `score` de reCAPTCHA contra `gateway.minScore` (0,5); cada incumplimiento es un fallo para la IP con `gateway-hostname-mismatch|action-mismatch|cdata-mismatch|low-score`. (2) **Métricas** por proveedor (`local|turnstile|hcaptcha|recaptcha`) y nivel (`pow|arithmetic|riddle|slider|gateway|bypass|failover`) con filtros en API y panel, y `verifiedRate` (24 h) en listado y detalle con ayuda. (3) **Fallo del proveedor en el navegador**: el widget informa `providerFailed` en el `solve`; con failover, desafío local endurecido (PoW con `gateway.clientFailoverExtraBits`, casilla forzada, fallo para la IP, `gateway-client-failover`, nivel `failover`); sin failover, rechazo. (4) `graceHours` (0 a 168) opcional en `rotate-secret` y `rotate-sitekey`, auditado, con campo en el panel. (5) `rateLimit` opcional por sitio e IP (Redis con memoria de respaldo; 429 con `Retry-After`). (6) `events: { storeClientIp, storeUserAgent, retentionDays }` apagado por defecto, filtros por IP exacta, prefijo v4/v6 y User-Agent, borrado auditado (`POST .../events/clear-client-data`, `CAPTCHA_CLIENT_DATA_CLEARED` es/en/pt), retención por sitio en la purga y aviso de datos personales en el panel y los docs. El `guardian-seed` acepta todas las secciones (misma validación). Docs: 03, 04a, 04b (8), 06, 09 y 12.
  - Recortes explícitos: (1) el aviso `providerFailed` viaja en `solve` (donde ya va la respuesta del desafío `gateway`), no en `issue` ni `redeem`; (2) el `hostname` del proveedor también se acepta si es el del propio servidor de captcha (el widget corre en su iframe, así que es lo que informan los proveedores), además del host firmado y permitido; (3) el `siteverify` y el token GCT-1 no cambian, así que `redeemed` no distingue el nivel `failover`; (4) el contador del límite por sitio cae a memoria por pod, no a la base, si no hay Redis (la base sería un costo por request); (5) el prefijo de IP tiene granularidad de octeto (v4) o de grupo (v6), no CIDR arbitrario; (6) `events.retentionDays` borra los eventos viejos del sitio completos, no solo la IP y el User-Agent; (7) no hay variables de entorno nuevas (el capítulo 03 solo aclara cómo conviven); (8) los tests Playwright/e2e no se corrieron.

## Oleada 17 — Escalada por volumen del captcha (rama `feat/w17-escalada-volumen`)

- [x] 17 — **Captcha: escalada por volumen, endurecer sin bajar y cupo del failover del navegador.** Sin migración: todo vive en `config` validado (bloque opcional `escalation`: `enabled`, `windowSeconds` 60..3600, `everyAttempts` 2..1000, `powBitsPerStep` 0..8, `requireGatewayAt`, `blockAt` (apagado por defecto, debe superar a `requireGatewayAt`), `failoverQuota` 0..20; parse estricto y laxo, defaults si falta, también por `PATCH` con ETag y `guardian-seed`). (1) **Volumen**: contador por sitio e `ipH` (nunca la IP; Redis ventana fija con memoria acotada de respaldo), +1 en `issue`, `solve` y `redeem`; cada tramo sube un escalón (nivel = máx de puntaje y volumen), `powBitsPerStep` bits por tramo mientras sea `pow` (tope 24), pasado el tope gateway o último local con PoW al máximo, `requireGatewayAt` fuerza el gateway, `blockAt` da 429 con `Retry-After`. (2) `chooseStep` ya no baja: sube al siguiente disponible o deja el más alto endurecido. (3) `providerFailed`/`unavailable` del navegador solo con volumen menor que `everyAttempts` y cupo `failoverQuota`; si no, `gateway-client-failover-denied` y `next` = gateway. (4) Razones en `errorCode` de los eventos (`volume-escalated`, `gateway-forced`, `volume-blocked`, `gateway-client-failover-denied`) sin tocar el enum de resultados. (5) admin-console: sección "Escalada por volumen" con ayuda (PoW = costo), validación y es/en/pt. (6) captcha-widget: 429 con `Retry-After` (aviso y reintento) y rechazo del failover. Docs: 03, 04a, 04b (8.3), 06, 09 y 12.
  - Recortes explícitos: (1) el volumen cuenta intentos (cada `issue` suma 1; `solve` y `redeem` solo leen el contador) y el evento `volume-blocked` se registra una vez por ventana; (2) sin IP conocida no se cuenta (ni se limita el failover); (3) los códigos de razón son `errorCode` y no resultados nuevos (el log del panel los muestra tal cual, sin lista tipada); (4) sin Redis el contador es por pod; (5) "al tope" se interpreta como pasar el último escalón (el último escalón local se sirve un tramo antes de ir al gateway).
- [x] 17b — **Batería red-team del captcha** (`test/e2e/captcha-red-team.e2e-spec.ts`, rama `test/w17-red-team-captcha`): bot PoW con señales inventadas contra la escalada (con y sin gateway, `blockAt`, ventana), abuso del failover, forja y manipulación, spoofing de IP/UA, cuerpo grande, honeypot, reglas de email M2M sin credencial y rate limit por sitio. Docs: 12 ("Batería red-team del captcha").

## Oleada 18 — Integración TekoApp (rama `feat/w18-tekoapp`)

- [x] 18a — **MFA obligatorio por cliente OAuth (además de tenant y rol).** Default verificado: `MFA_DEFAULT_MODE` ya es `optional` (Joi `default("optional")`) y un tenant nuevo sin `settings.mfa` hereda ese default, así que **no se cambió ningún default**: MFA sigue opcional y se vuelve obligatorio solo si se configura. Migración aditiva `20261229000000_client_mfa_policy` (`client.mfa JSONB` nulo con CHECK de objeto y sync del trigger de auditoría de datos; nulo = el cliente no aporta política). Regla (`mfa-policy.ts`): modo efectivo = el más estricto entre tenant, roles del usuario y cliente; factores = intersección (tenant, unión de roles, cliente); lo ausente no aporta, el cliente solo declara `optional` o `required` (un `off` guardado se ignora) y `parseClientMfa` es tolerante (lo inválido no aporta). Integración con el `client_id` de la interacción: login con contraseña (`AuthenticationService`), segundo factor y enrolamiento (`MfaFlowService`, mismos factores que la política efectiva), login federado y SSO (un cliente `required` pide al menos `acr` 2: una sesión sin segundo factor abre el step-up). Con `required` y sin factor, enrolamiento forzado como con `required` por tenant; `amr`/`acr` reales (`mfa`, `urn:guardian:acr:2`). API: `mfa` en el alta y `PATCH` del cliente OAuth (`null` la quita; 422 `OAUTH_CLIENT_INVALID` con `mfa`, `mfa.unknownKey`, `mfa.mode`, `mfa.allowedFactors`, `mfa.allowedFactors.disjoint` si no comparte factores con el tenant; step-up ya existente), y la política del tenant/rol (que ya se editaba por `PATCH /tenants`) pasa de 400 a 422 `TENANT_INVALID` con razones cerradas sin nombres de rol. Auditoría `MFA_POLICY_CHANGED` (es/en/pt) para tenant y cliente. `guardian-seed`: `clientMfa` en el `seed.json` para los clientes BFF. admin-console: sección MFA en el alta y en la ficha del cliente, y factores y modo de un rol en Tenants (es/en/pt, InfoTip "opcional por defecto; obligatorio solo si lo marcás"). Docs: 03 (3.14.1 con ejemplo móvil + backoffice), 04b (secciones 4 y 17), 05 (5.9 con mermaid) y 06.
  - Recortes explícitos: (1) el autoservicio de factores de "Mi cuenta" y el device grant no están ligados a un cliente: rigen tenant y roles; (2) no hay pantalla aparte para la política de roles: se edita el modo de un rol por vez desde Tenants (factores del rol solo por API); (3) el seed solo acepta `clientMfa` para `guardian-console` y `guardian-account` (el seed no crea otros clientes); (4) los tests de la consola no cubren la edición del rol en Tenants.
- [x] 18b — **Catálogo de permisos por aplicación con audiencia por recurso en el token.** Investigación previa (lo que había): `Role`/`Permission`/`RolePermission`/`UserRole` existían, pero `Permission` es un catálogo **global** de administración sin tenant ni recurso; `/oauth2/token` ya aceptaba `resource`/`audience` (`resolveAudience`) acotado a `Client.audiences` (la allowlist del cliente; `invalid_target` si no); el claim `permissions` ya lo leían las librerías (`principalFromClaims`, `requirePermissions`) pero **el servidor nunca lo emitía** y su matcher solo admite 2 segmentos; los scopes de API clients (`api-clients/scopes.ts`) son de máquina; no había "resource server" registrado. **Se extendió, no se duplicó:** roles y asignaciones a usuarios son los existentes, y la allowlist de recursos de un cliente es `Client.audiences`. Lo nuevo: migración `20261230000000_resources_permissions` (`resource_server`, `resource_permission`, `role_resource_permission`, con las columnas estándar y el trigger de auditoría de datos, únicos parciales para borrado lógico, CHECK de la clave `^[a-z][a-z0-9_-]{0,40}(:[a-z0-9_*-]{1,40}){0,3}$` y `resources:*` repartido a los `admin` de sistema existentes); `ResourceClaimsService` (el access token pedido para un recurso registrado y vivo del mismo tenant lleva `permissions` = permisos de los roles vigentes del usuario ∩ catálogo de ESE recurso, acotado por los scopes pedidos que nombran permisos del catálogo; también en `refresh_token`, token exchange y jwt-bearer porque vive en `TokenIssuerService`); `permissions` pasa a claim **reservado** (un `map` no lo puede forjar) y la introspección lo devuelve; API de administración `/v1/admin/tenants/:tenantId/resources` (CRUD con borrado lógico + restore, catálogo, `grants`, `PUT .../roles/:roleId/permissions`; step-up en borrar recurso, borrar permiso y asignar; auditoría `CONFIG_*` con verbo `admin.resources.*`); `guardian-seed` con `resources`; librerías: `requireResourcePermissions(aud, ...)` en express y `@RequireResourcePermissions` en nestjs sobre un campo nuevo de la hoja de política del core (`audience` + `resourcePermissions`, matcher de recurso con la gramática ampliada y comodín final por prefijo, **sin tocar** el matcher de administración) y en Java `Permissions.resourceMatches/resourceCovers`, `Principal.hasResourcePermission` y `@guardianAuthz.hasResourcePermission` (Boot 2 y 3); admin-console: pantalla "Recursos (APIs)" (`admin-resources`, catálogo, asignación a roles, CSV, InfoTip, tutorial y es/en/pt) y casillas de recursos en el alta del cliente OAuth. Docs: 01, 03, 04a, 04b (sección 22), 05 (5.19), 06, 08, 09, 11 (11.10, app de servicios con API, backoffice y móvil, con validación sin librerías) y THEMING.
  - Recortes explícitos: (1) con más de un recurso registrado en `aud` no se emite `permissions` (nunca se mezclan; hay que pedir un `resource` por token); (2) los permisos de recurso se asignan **solo por rol** (no hay permisos directos de usuario: el patrón existente trae ABAC y maker-checker que acá no aplican); (3) M2M no tiene asignación propia: `permissions` = scopes del cliente que están en el catálogo del recurso; (4) el tope es 200 permisos por **catálogo** (no se trunca el token: se rechaza con 422 al definir el catálogo); (5) la allowlist de recursos del cliente es `audiences` (sin columna nueva) y la consola solo la ofrece en el alta (la edición del cliente sigue siendo por API); (6) no hay descubrimiento de recursos en `.well-known` (no hizo falta); (7) `requirePermissions` conserva la gramática de administración: los permisos de recurso con 3 o 4 segmentos o `_` usan `requireResourcePermissions`; (8) Spring valida `aud` en el resource server (`guardian.audience`) y `hasResourcePermission` solo los permisos.
- [x] 18c — **Eventos al negocio: emisión firmada, reintentos, idempotencia y contrato.** Lo que ya existía (verificado): `WebhookEndpoint` por tenant con `events[]`, `maxRetries`, backoff y clave GRS-1 derivada y rotable (admin API, pantalla), y `WebhookSignerService.deliverWithRetry`, **sin ningún llamador de negocio** (nadie emitía eventos; `events[]` era texto libre `recurso.acción`). Lo nuevo: catálogo cerrado y versionado (`modules/webhooks/event-catalog.ts`: `user.created|updated|deleted|restored|locked|unlocked|email_verified|password_changed|mfa_enrolled|mfa_removed|roles_changed` y comodín `user.*`), validación de `events[]` con 422 `events`/`events.unknown`/`events.duplicate` (compatible: editar sin mandar `events` no revalida y lo viejo guardado se ignora al despachar); outbox transaccional (migración aditiva `20261231000000_webhook_outbox`: `webhook_event` con `seq` bigserial y `webhook_delivery`, tablas operativas sin trigger de auditoría de datos, CHECK de estado/tipo/payload objeto) escrito con el MISMO cliente transaccional en alta/edición/borrado/restore de usuario, autoregistro, JIT, verificación de correo, reset y cambio de contraseña, bloqueo por intentos, roles (admin, membresía y mapeo JIT); `user.mfa_enrolled` y `user.mfa_removed` se escriben justo después del cambio (el factor se activa sin transacción), best effort con `emitSafe` y test. Despachador (`WebhookDispatcherService` + scheduler, `WEBHOOKS_DISPATCH_ENABLED|_INTERVAL_MS|_BATCH`): un intento por ciclo con backoff persistido en `next_attempt_at`, `Retry-After` respetado, permanente (4xx/host no permitido) `failed`, `maxRetries` agotados `failed` (dead-letter), endpoint borrado `discarded`, pausado queda `pending` sin gastar intentos; lease entre réplicas con `updateMany` condicional (compare-and-set sobre estado, intentos, próximo intento y `locked_until`, 60 s) y no `FOR UPDATE SKIP LOCKED`: el repo no usa SQL crudo para colas y el CAS corre igual sobre el FakePrisma de los e2e. Contrato: cuerpo `{ id, type, version, occurredAt, sequence, tenant, data }` con `id` estable entre reintentos y cabeceras `Guardian-Event-Id|Type|Delivery-Attempt` **dentro de la firma GRS-1** (`WebhookSignerService.sign` acepta cabeceras extra firmadas). API admin: `GET .../webhooks/events`, `GET .../deliveries` (estado, tipo, fecha, paginado, más nuevas primero), `GET .../deliveries/:id` (metadatos + payload, sin firma), `POST .../redeliver` (entrega nueva del mismo evento) y `POST .../test` (`webhook.test`), con `webhooks:read|update`, 404 entre tenants y auditoría `WEBHOOK_REDELIVERED`/`WEBHOOK_TEST_SENT` (es/en/pt). Purga con `WEBHOOKS_RETENTION_DAYS` (30). Librerías: `verifyWebhook` en `@josepanz/guardian-core` (firma + cabeceras firmadas coherentes con el cuerpo + dedupe por `id` con `WebhookEventStore` inyectable, `MemoryWebhookEventStore` por defecto y `release()`). admin-console: casillas del catálogo en vez de texto libre, historial de entregas con filtros, detalle como texto, reentregar y enviar prueba (es/en/pt, InfoTip). Docs: capítulo nuevo 14 (contrato completo con tabla de `data` por evento, firma, reintentos y tiempos, idempotencia, orden, dead-letter, reentrega y receptores en Node con helper, Node con `node:crypto` y Java), 03 (3.12.1), 04b (§19), 06, 08, 09, 12 y 00.
  - Recortes explícitos: (1) no se emiten `session.revoked` (no hay una operación de sesión con tenant que lo origine de forma uniforme) ni `consent.accepted` (el concepto no existe todavía); `user.unlocked` solo se emite al confirmar un reset de contraseña (no hay operación de desbloqueo manual ni evento al vencer el bloqueo); (2) `sequence` es una posición global de inserción (con huecos), no un contador por agregado: el orden no está garantizado y se documenta; (3) ~~el helper Java no se escribió~~ (resuelto en 20f: `WebhookVerifier` en core, con el parser `Json` propio del core); (4) reentregar y enviar prueba no piden step-up (no exponen ni rotan secretos); (5) las entregas de un endpoint pausado quedan `pending` y se purgan por antigüedad (no se descartan al pausar); (6) ~~no hay métricas propias del despachador~~ (resuelto en 20f: métricas OpenTelemetry; el SQL del capítulo 12 sigue sirviendo); (7) los tests de integración con PostgreSQL real (`*.int-spec`) y la verificación de la migración contra una base real no se corrieron en este equipo.
- [x] 18d — **Despliegue liviano en UN solo servicio (free-tier).** Imagen nueva `guardian-standalone` (`deploy/docker/standalone.Dockerfile`, multi-stage, usuario `node`, sin `latest`, base fijada por digest, `HEALTHCHECK` sobre `/health/live`, `NODE_OPTIONS=--max-old-space-size=320`): el auth-server sirve también login-ui y admin-console. **Diseño (no hay nginx ni proxy):** `SERVE_UI=true` (APAGADO por defecto; las 4 imágenes y k8s no cambian) monta un middleware (`bootstrap/static-ui.ts`) que carga `<UI_STATIC_DIR>/login` y `/admin` en un mapa en memoria (búsqueda exacta: sin traversal), solo GET/HEAD y antes de los parsers; las UIs comparten origen con el issuer (los dos `index.html` conviven porque los assets de Vite llevan hash y `/theme` es común; si dos archivos del mismo nombre difieren, el arranque falla). Rutas: la tabla cerrada de pantallas de login-ui (`LOGIN_UI_ROUTES`) → su index; `/` y cualquier ruta sin extensión fuera de la API → index de admin-console; `/oauth2`, `/userinfo`, `/v1`, `/captcha/v1`, `/health`, `/.well-known` jamás caen en el fallback (404 JSON de Nest). Dos tests de coherencia leen el código real: `LOGIN_UI_ROUTES` contra `login-ui/src/router.ts` y `RESERVED_PREFIXES` contra el prefijo de cada `@Controller`. **CSP:** como cabecera, equivalente a `security-headers.conf.template` (`script-src 'self'`, sin `unsafe-inline`/`unsafe-eval`, `frame-src 'self'` en login-ui y `'none'` en admin, `frame-ancestors 'none'`, `GUARDIAN_CSP_{FONT,STYLE,IMG}_ORIGINS` validados con la misma regla de nginx), más nosniff, Referrer-Policy, COOP y Permissions-Policy; `assets/` con `immutable`, el resto `no-cache` con ETag/304 y gzip precomprimido. `/theme/config.json` lo genera el servidor. **Arranque:** `MIGRATE_ON_START` (`prisma migrate deploy` como proceso hijo con entorno mínimo, sin master keys) y `SEED_ON_START` (el `seed.js` existente, que ya honra `GUARDIAN_SEED_FILE` y `_OPTIONAL`) dentro de UN advisory lock transaccional (`pg_advisory_xact_lock`, compatible con pooler de transacción; la migración usa `MIGRATE_DATABASE_URL` directa o de sesión), timeout `MIGRATE_TIMEOUT_SECONDS`, falla cerrado; `PORT` ya era la variable del puerto. Sin Redis todo funciona (los e2e corren así): se documenta qué pasa a memoria por instancia. Perfil `standalone` de compose (512 MB, sin Redis). CI (`ci-deploy`): hadolint ya cubre el nuevo Dockerfile, `compose config` del perfil y un job que construye la imagen y levanta DOS instancias a la vez con `--memory=512m`, Postgres de servicio, `MIGRATE_ON_START` y `SEED_ON_START`, espera `/health/ready`, pide discovery, JWKS, `/login` y `/` (CSP presente sin `unsafe-*`, nosniff, no-cache, asset inmutable, la API no la pisa el fallback), verifica `OOMKilled=false` y un reinicio. Release (GitHub y GitLab): `guardian-standalone` en la matriz con la misma versión, SBOM, firma cosign y provenance. Manifiestos `deploy/paas/` (`render.yaml`, `fly.toml.example`, README con Railway y Koyeb), con placeholders y `example.com`. Docs: 01 (sección «Despliegue en un solo servicio», mermaid, pasos Render+Supabase y Fly+Neon, límites, pase a 4 imágenes/k8s sin migrar datos), 03 (3.19 y checklist), 12, 00 y `.env.template`.
  - Recortes explícitos: (1) **ni la imagen ni el job de CI se pudieron ejecutar en este equipo** (Docker prohibido): hadolint tampoco; lo validan los workflows (`ci-deploy` job `standalone`), y es la primera vez que corre ese Dockerfile; (2) la imagen incluye el árbol completo de la imagen `migrate` (con devDependencies) en `/opt/migrate` para tener la CLI de Prisma: pesa más en disco, no en RAM; el motor de migración se precarga en el build con `prisma --version` (best effort: si no se bajara, se descarga al primer arranque y exige salida a internet); (3) no hay Trivy del standalone en `security.yml` (solo escanea la imagen del auth-server); (4) las UIs se sirven en la raíz del origen (no bajo un prefijo): si algún día una ruta de pantalla de login-ui coincide con una de admin, gana login-ui (hoy no hay colisión); (5) el `custom.css` del tema es el de la imagen (sin volúmenes en free-tier; se personaliza con branding por API o una imagen derivada); (6) la master key va por variable de entorno (`MASTER_KEY_ALLOW_ENV_IN_PRODUCTION`) porque los PaaS no dan secretos como archivo, con warning; (7) `TRUSTED_PROXIES` de cada PaaS no se pudo verificar: se documenta cómo decidirlo y no se inventan rangos (20f: capítulo 3.20, de dónde sacar los rangos de Render, Fly.io, Railway, Heroku, Cloud Run, Azure, AWS ALB y Cloudflare); (8) no se probó contra Render, Fly, Supabase ni Neon reales; (9) `SEED_ON_START` exige `GUARDIAN_SEED_ADMIN_EMAIL` y contraseña en cada arranque mientras esté encendido.
- [x] 18e — **Integración sin librerías de guardian: ejemplos en varios lenguajes verificados en CI.** Mini proyectos en `docs/examples/no-libs/<lenguaje>/` con versiones exactas, todos con la misma regla (alg en lista cerrada `ES256`/`RS256`, `typ at+jwt`, `iss` exacto, `aud` = recurso, `exp`/`nbf` con 30 s, caché de JWKS con refresco limitado ante `kid` desconocido, `permissions` → 403, `acr`/`auth_time` → 401 `insufficient_user_authentication` RFC 9470, `cnf` rechazado): **Node** (`jose` 6.3.1, `node:http`, 8 pruebas con clave generada en el test), **Java 17** (`nimbus-jose-jwt` 10.3 sin Spring, más nota de Spring Resource Server), **Go** (`golang-jwt/jwt/v5` 5.4.0 + `keyfunc/v3` 3.9.2, `net/http`, pruebas), **Python** (`PyJWT[crypto]` 2.15.1, función pura + `http.server`, caché propia porque `PyJWKClient` no limita el refresco, 9 pruebas), **.NET 8** (`JwtBearer` 8.0.34, políticas de permiso y acr con `IAuthorizationMiddlewareResultHandler` para el 401 de step-up) y **Dart** (`jose` 0.3.8 + `shelf` 1.4.3, más `flutter_login.dart.txt` con `flutter_appauth`, no compilado). Guía: sección 10.8 del capítulo 10 (checklist de 10 reglas, tabla de perfiles `classic`/`hybrid`/`pq` y cómo dejar un backend en `classic`, fragmentos literales por lenguaje, introspección RFC 7662 como alternativa, errores comunes); enlazada desde 00, el intro del capítulo 10 y 11 (paso 5b). Test de sincronía `node/docs-examples/test/no-libs-sync.test.ts`: cada bloque de la guía con primera línea `// archivo: docs/examples/no-libs/...` (o `# archivo:`) debe ser un fragmento literal del archivo real. CI nueva `.github/workflows/docs-snippets.yml` (un job por lenguaje, acciones fijadas por SHA, `contents: read`, 10 min) y `docs/examples/**` agregado a los paths de `ci-node`.
  - Recortes explícitos: (1) **Go, .NET y Dart no se pudieron compilar en este equipo** (sin toolchain): solo los verifica el workflow; el de Go corre con `GOFLAGS=-mod=mod` y genera `go.sum` en CI (falta commitearlo), Dart no trae `pubspec.lock` ni pruebas (20f: pruebas de Dart, Java y .NET agregadas), .NET y Java no traen pruebas de unidad (resuelto en 20f) (Java se verificó a mano con un programa desechable: acepta el válido y rechaza `typ`, `aud`, vencido, `cnf`, `none` y `HS256`); (2) la JWKS con una clave `AKP` (perfiles `hybrid`/`pq`) se probó con `jose`, Nimbus y PyJWT pero no con `keyfunc` ni Microsoft.IdentityModel; los tokens `pq` (ML-DSA-65) no los verifica ninguna librería estándar: el backend debe usar `classic`; (3) ~~no hay proyecto PHP~~ (resuelto en 20f: `docs/examples/no-libs/php`); (4) los redirect URIs con esquema propio (`com.example.app:/callback`) **siguen sin soporte** en guardian (solo `https`, y `http` a loopback fuera de producción): la guía de Flutter propone App Links/Universal Links, el esquema propio llega en otra oleada; (5) los ejemplos no validan la prueba de posesión DPoP/mTLS: rechazan todo token con `cnf`; (6) ~~el fragmento de Spring Security es texto, no se compila~~ (resuelto en 20f: `docs/examples/spring-resource-server`, compilado y probado en CI); (7) `requirements.txt` fija versiones exactas pero sin hashes.
- [x] 18f — **SMS apagable a propósito (`NOTIFY_SMS_PROVIDERS=none`) y humo de CI del standalone.** El job `standalone` de `ci-deploy` no arrancaba (`NotificationConfigError`: producción exigía proveedor de SMS y de email). `none` apaga el canal SMS: no falla el arranque (un log único `canal sms apagado`), y el factor `sms` se quita de la política MFA efectiva (`MfaService.policyFor`, vía `NotificationPort.isChannelEnabled`), así que no se ofrece, enrola, envía ni verifica, con el mismo camino de «factor no admitido». **Decisiones:** `none` gana sobre los proveedores de SMS de la base (se ignoran y el arranque avisa); no se combina con otros nombres; **el email no admite `none`** (sirve a verificación y reset). Tests: esquema, registro de proveedores, bootstrap con `none`, factor `sms` no disponible y un test que valida contra el esquema, en `NODE_ENV=production`, el juego de variables del humo (extraído del workflow y del Dockerfile). Docs: 01, 03 (3.9), `render.yaml`, `fly.toml.example` y `.env.template`.

## Oleada 19 — CI más rápido y móvil

- [x] 19a — **CI: no repetir lo pesado en qa y master sin perder calidad.** Workflow reutilizable `promotion-gate.yml` (salida `heavy`, permisos `contents/actions/checks: read`, fail-open): en develop y PRs a develop corre todo; en PRs a qa/master y pushes a qa/master saltea `images` y `standalone` (`ci-deploy`) y `trivy-image` (`security`) si `FULL_CI_QA`/`FULL_CI_MASTER` no fuerzan, el ancestro común con develop pasó `ci-deploy`, `security` y `ci-node` en su push, y solo cambiaron archivos de release (lista cerrada: `CHANGELOG.md`, `node/{apps,packages}/*/package.json`, `node/package.json`, `java/gradle.properties`, y en los manifiestos solo la línea de versión). `release.yml` nunca se saltea. `cancel-in-progress` solo en PRs. `pip install --require-hashes` con requirements generados con pip-compile (alerta Scorecard Pinned-Dependencies). Ver [12.8](guide/12-operacion.md).
  - Recortes explícitos: (1) los rulesets no exigen checks por nombre, así que no hay riesgo de checks pendientes; (2) el gate se probó contra la API real de GitHub pero no dentro de Actions (el workflow reutilizable solo se valida ahí); (3) `npx` con versiones fijas en `release.yml` queda como está (las dependencias transitivas no tienen hashes).

- [x] 19b — **Apps nativas: redirect con esquema propio (RFC 8252) y loopback.** Investigación previa: no existía un tipo de aplicación (solo `type` público/confidencial y `tokenEndpointAuthMethod`); `isValidRedirectUri` solo aceptaba https (y http a `localhost`/`127.0.0.1`/`[::1]` fuera de producción); PKCE S256 ya era obligatorio para TODOS los clientes (sin interruptor por cliente); el refresh ya rota con detección de reuso (`rotateRefreshToken`, 5.7); el "saltear consentimiento" es `requireConsent: false`. Lo nuevo: migración `20270101000000_client_application_type` (enum `application_type` `web|native`, columna `client.application_type` por defecto `web`, `trusted_first_party`, CHECK nativo ⇒ público y `trusted_first_party` ⇒ nativo); `common/oauth/redirect-uri.ts` (validador puro con razones cerradas y `redirectUriMatches`); `clientProblems` con las reglas de nativo (`applicationType.native.public`, `.cookieSession`, `requireConsent.nativePrivateScheme`, `trustedFirstParty.native`); `/oauth2/authorize` y `post_logout_redirect_uri` comparan exacto salvo el puerto del loopback IP de un nativo; un nativo nace con `requireConsent: true` y el flag auditado `trustedFirstParty` (`CLIENT_TRUSTED_FIRST_PARTY_CHANGED`, es/en/pt) es la única forma de omitirlo con esquema propio; `applicationType` es inmutable tras el alta; seed `demo-native`; login-ui sigue la denegación hacia un esquema propio de dominio inverso (allowlist cerrada); admin-console: selector de tipo de aplicación, validación en vivo por línea (espejo del servidor, es/en/pt), InfoTip App Links vs esquema propio vs loopback y casilla de cliente de confianza. Docs: 04b (sección _Clientes nativos_), 05 (flujo nativo), 06, 10.8.8 (Flutter, ya con esquema propio) y su fragmento `flutter_login.dart.txt`, 11.11 (caso móvil). Sin variables nuevas (03) ni cambios en el discovery.
  - Recortes explícitos: (1) los clientes de un API Client no exponen `applicationType` (siempre `web`); (2) el espejo de validación de la consola no conoce `isProduction`, así que para web acepta http a loopback aunque el servidor lo rechace en producción (el 422 manda); (3) la consola no edita `applicationType` ni `trustedFirstParty` de un cliente existente (el tipo es inmutable; el flag se cambia por API con `PATCH`); (4) no se probó contra un dispositivo real ni contra una base PostgreSQL (la migración se revisó a mano; los e2e usan el harness sin base).

- [x] 19c — **Login con Google y con Apple.** Investigación previa: ya existía la federación OIDC genérica (`FederationService`: authorization_code + PKCE S256 + `state` HMAC + `nonce`, `id_token` contra JWKS, `email_verified` para el JIT, `federatedMfaPolicy`, errores genéricos, transacción persistida por `state`, allowlist de salida) administrada como fuente en admin-sources/SourcesPage; el resolver JIT **nunca** vinculaba por email; `trusted_issuer` + `jwt-bearer`/`token-exchange` existen pero solo para clientes confidenciales y con JWKS registrada a mano. Lo nuevo (sin migración: todo vive en `identity_source.config` y en el secreto cifrado): `federation-provider.ts` (presets Google/Apple, `claimIsTrue`, `hd`, audiencias, nombre de Apple saneado, `providerConfigProblems` compartido por API y seed), `apple-client-secret.ts` (JWT ES256 con la `.p8`, `kid` = Key ID, `iss` = Team ID, `sub` = Services ID, `aud` de Apple, `exp` a 10 min, firmado por canje; clave validada como EC P-256), variantes dentro de la misma federación (`response_mode=form_post`, `hd`, `audiences`, `email_verified` como texto, `user` de Apple solo completa un nombre vacío), `POST /v1/federation/callback` con respuesta 303 (la transacción es por `state` en la base, sin cookie, así que el POST cross-site no necesita `SameSite=None`), `linkByVerifiedEmail` (default **false**, solo con email verificado por el IdP y cuenta local activa de la fuente `internal` o sin fuente, auditado como `JIT_LINKED`/`jit.link` y `admin.identity-sources.link-by-email.enable`, es/en/pt), `GET .../identity-sources/presets` y `preset` en el alta (lo fijo del proveedor pisa al cliente; 422 con razones cerradas `secret`, `kind`, `config.teamId`, `config.keyId`, `config.provider`, `config.issuer`, `config.allowedHostedDomains`, `config.audiences`...), `federationSources` en el seed (secreto por `secretEnv`/`secretFile`, solo crea, omite si falta el secreto), botones de marca en login-ui (SVG inline como componente, sin estilos en línea, texto es/en/pt; el servidor expone `provider` solo para Google y Apple) y la plantilla de proveedor en SourcesPage (campo de secreto de solo escritura, aviso de los hosts de la allowlist, es/en/pt). Docs: 04b (6.0), 05 (5.8, flujo Apple con mermaid), 06, 03 (3.12.0), 01 (seed), 10 (10.3.3 y 10.8.8), 11 (11.5 y 11.12 caso móvil), 12 (12.9 allowlist y rotación de la `.p8`).
  - Recortes explícitos: (1) **no hay login nativo con `id_token` de Apple o Google** (SDK del dispositivo): `jwt-bearer` y `token-exchange` exigen cliente confidencial, la JWKS del emisor de confianza se registra a mano (no se descarga y Apple y Google la rotan) y no verifican un `nonce` de la app, así que no se documentó una receta insegura; queda para la oleada 20, y el camino móvil de hoy es abrir login-ui en el navegador del sistema; (2) las notificaciones servidor a servidor de Apple (revocación de consentimiento, baja de cuenta) no se reciben: la baja se hace a mano; (3) no se probó contra Google ni Apple reales (IdPs simulados en proceso con firma ES256 verificada, sin Docker ni base PostgreSQL); (4) la consola no edita campos de una fuente existente más allá de habilitar y la política MFA (como antes): `config` y `secret` (rotar la `.p8`) se cambian por API con `PATCH`; (5) `linkByVerifiedEmail` no vincula cuentas de LDAP ni ya federadas ni sin email verificado en guardian; (6) el nombre de la fuente no cambia la marca del botón (Google y Apple siempre dicen "Continuar con Google/Apple").
- [x] 19c-bis — **Binding del `state` de federación al navegador (login CSRF).** Hallazgo: el callback completaba el login con solo un `state` válido, sin ligarlo al navegador que inició el flujo; un atacante podía iniciar un login federado en su navegador, autenticarse en el IdP con su cuenta y hacer que la víctima abriera su `/v1/federation/callback?code=…&state=…` (GET en Google/OIDC genérico, POST `form_post` en Apple): la víctima quedaba con la cookie SSO de la cuenta del atacante. Corrección (RFC 6749 §10.12), sin migración: `GET /v1/federation/start` (navegación top-level en el origen del issuer; `POST /federate` ahora solo valida y devuelve su URL, login-ui no cambia porque ya navegaba a la `redirectUrl`) genera un binding de 256 bits, guarda solo su HMAC (`federation-binding`) en el secreto cifrado de la transacción y fija `__Secure-gd_fed_<12 caracteres del hash del state>` (`HttpOnly; Secure; SameSite=None; Path=/v1/federation/callback; Max-Age=600`, una por transacción para soportar pestañas en paralelo; `SameSite=None` por el POST cross-site de Apple, con el `Path` acotado); `complete` exige la cookie y compara en tiempo constante antes de canjear el código; si falta o no coincide, error genérico a `/error` (sin revelar la interacción), transacción consumida, sin SSO, log `federation-binding-mismatch`; el callback borra la cookie en éxito y fallo. Tests: unitarios de `federation-binding` y e2e (GET y POST con cookie correcta, sin cookie, cookie de otra transacción o forjada, reuso del state tras fallo, pestañas en paralelo, atributos de la cookie) en `identity-sources` y `federation-providers`. Docs: 05 (5.8, flujos genérico y Apple), 04a (`GET /federation/start`, `/federate`, callback), 12 (12.9, cookie y `SameSite=None`). Recorte: el evento queda en el log (no en el catálogo de auditoría, para no sumar entradas es/en/pt por un intento hostil sin usuario identificado). Las transacciones en vuelo al actualizar fallan una vez en genérico.

- [x] 19d — **Aceptación de términos dentro del login y evento `consent.accepted`.** Investigación previa: no existía nada (el catálogo de webhooks decía explícitamente que `consent.accepted` no se emitía porque el concepto no existía). Puntos de integración que ya existían y se reutilizaron: `InteractionService.finishLogin` es el único cierre de login de **todas** las fuentes (contraseña, MFA, passkey, federación y JIT), `begin` resuelve el SSO y `prompt=none`, `claim` emite el código, el catálogo de pantallas (`SCREEN_CATALOG_VERSION`), el outbox transaccional de webhooks (18c), el patrón de recursos de 18b (migración con columnas estándar y trigger de auditoría de datos, permisos `x:*` repartidos a los `admin`, controller con `@RequirePermissions` y `@StepUp`) y `toCsv` con neutralización de fórmulas. Lo nuevo: migración `20270102000000_legal_documents` (`legal_document` con columnas estándar, único parcial `(tenant, type, version)` entre los vivos y `CHECK` del catálogo `terms|privacy`; `legal_acceptance` solo-INSERT con trigger que rechaza el `UPDATE`, FK en cascada al usuario; permisos `legal:*` a los `admin` de sistema), `modules/legal` (`legal-rules.ts` puro: validación de contenido con razones cerradas, versión vigente y "falta aceptar"; `LegalService`), paso `terms` en la interacción (`GET/POST /v1/interactions/:id/terms` y `/terms/decline`; `step: "terms"` en la descripción; antes de avisos y consentimiento; 404 si no está autenticada; `claim` lo reverifica y falla cerrado con `TERMS_NOT_ACCEPTED`; con `prompt=none` o SSO, `consent_required`; rechazar cancela con `access_denied` reutilizando el camino de denegar consentimiento, también en device grant), alta autoservicio con `GET /v1/tenants/:slug/legal` y `acceptedDocuments` (422 `TERMS_REQUIRED` independiente de si la cuenta existe; la aceptación entra en la transacción del alta), `GET /v1/me/legal`, evento `consent.accepted` (`id`, `documentType`, `documentId`, `version`, `acceptedAt`; misma transacción que la aceptación; sin comodín de familia), API de administración (`legal:read|create|delete|users|export`; publicar y borrar con step-up; versiones inmutables, número asignado por el servidor y nunca reutilizado, vigencia que solo avanza; `acceptedCount` agregado, personas con `legal:users`, CSV con `legal:export` auditado como `LEGAL_EXPORTED`; aceptación auditada como `LEGAL_ACCEPTED`, es/en/pt), `legalDocuments` en el seed (solo crea la versión 1 de un tipo sin historial), catálogo de pantallas **versión 6** (`terms` y `admin-legal`) en servidor, consola y login-ui, pantalla `TermsScreen` y casillas en el alta y sección en Mi cuenta (login-ui), y pantalla `LegalPage` en la consola (lista, publicar, personas, CSV, borrar y restaurar, InfoTips, tutorial y selector de eventos de webhook con el evento nuevo; es/en/pt). Tests: unitarios del cálculo ("falta aceptar", vigencia futura/informativa/borrada, validación de contenido), del seed y del catálogo de auditoría; e2e sin Docker del login con términos (aceptar, parcial 422, rechazar → `access_denied`, `prompt=none` → `consent_required`, nueva versión obliga a reaceptar, fail-closed en `resume`, alta con casillas, federado vía IdP simulado, Mi cuenta, outbox con datos mínimos) y de la API (permisos por ruta, step-up, validación, vigencia programada, conteos sin identidades, personas, CSV auditado, borrado/restore y aislamiento entre tenants); en las UI, pantalla de términos, alta, Mi cuenta, lista y publicación de la consola. Docs: 04a (6, 8), 04b (23), 05 (5.20 con mermaid), 06, 07, THEMING, 11 (11.13), 12 (12.10), 14 (evento), 01 (seed) y 03.
  - Recortes explícitos: (1) la aceptación **no guarda IP ni User-Agent** (mínimo dato personal): el esquema `ipH` existente es del captcha y atarlo a su llavero crearía una dependencia indebida; (2) **no se agregan claims** al `id_token` ni a `userinfo` (no hay un patrón de claims por tenant para esto; quien lo necesite usa el evento o la API de administración); (3) guardian solo hace borrado lógico de usuarios, así que la purga de aceptaciones es el `ON DELETE CASCADE` ante un borrado físico y la purga periódica no las toca; (4) tras aceptar términos no se muestran los avisos no bloqueantes (contraseña por vencer, nombre faltante) en ese mismo inicio de sesión: siguen en Mi cuenta; (5) `ConsentScreen` no redirige a `/terms` si se abre a mano con términos pendientes (el servidor igual no emite código, `claim` es la garantía); (6) los tokens ya emitidos siguen vigentes hasta su vencimiento: la exigencia rige al pedir un código nuevo; (7) el contenido del documento es un enlace https y/o texto plano corto (2000 caracteres): no hay HTML, markdown ni versionado del contenido de la página enlazada; (8) no hay aceptación por administración en nombre de otra persona ni "revocar aceptación"; (9) tipos fuera de `terms` y `privacy` requieren sumar el valor al catálogo y al `CHECK` de la migración.

- [x] 19e — **Guía de Flutter con paquetes OIDC estándar (sin SDK propio).** Decisión: **no se crea un SDK de Dart/Flutter**. El login móvil es Authorization Code + PKCE en el navegador del sistema (RFC 8252) y `flutter_appauth`, `flutter_secure_storage` y `http` ya lo resuelven contra el discovery de guardian; un SDK propio sería más código de seguridad por mantener, atado a un framework y sin capacidad nueva. Se documentó en `docs/guide/10` sección **10.9** (alta del cliente nativo con la API admin, esquema propio vs App Links vs loopback con sus contras según RFC 8252 §8.6, configuración de Android e iOS con `assetlinks.json` y `apple-app-site-association`, login con `resource`/`prompt`/`acr_values`, guardado seguro, refresh con rotación y `invalid_grant` como cierre local, step-up RFC 9470, 403, logout con `post_logout_redirect_uri`, Google/Apple por el login de guardian, términos y MFA en el navegador, errores comunes y mermaid); 10.8.8, 11.11 y el README de `no-libs` apuntan a ella. Código: `flutter_login.dart.txt` ampliado a un `AuthService` completo y la lógica pura sin Flutter (`parseStepUp`, `needsRefresh`, `mustLogOut`) en `step_up.dart` con pruebas `package:test` (1.34.0); el job `dart` de `docs-snippets.yml` ahora corre también `dart test`, y los fragmentos de la guía están atados por el test de sincronía.
  - Recortes explícitos: (1) ~~el `seed.json` no declara clientes OAuth propios~~ (resuelto en 20f: `oauthClients`); (2) el login nativo con `id_token` de Google o Apple sigue siendo de la oleada 20; (3) ~~lo de Dart/Flutter solo se verifica en la CI~~ (20f: se corrieron `dart analyze`, `dart test` y `flutter analyze` con el Dart 3.12.2 y Flutter 3.44.8 que sí hay en el equipo; el `flutter analyze` pasó a un job de CI) (en esta máquina no hay Dart ni Flutter): `dart analyze`, `dart test`, la resolución de `test` 1.34.0 (exige SDK 3.11, por eso el `sdk` del pubspec pasó a `>=3.11.0`) y el servicio de Flutter no se corrieron localmente.

## Oleada 20 — Nativo e importación (rama `feat/w20-nativo`) — **CERRADA (20a–20f)**

- [x] 20a — **Importar usuarios con hashes heredados, evento `session.revoked` y auditoría del binding de federación.**
  - **Hashes heredados.** `verifyPassword` (core) despacha por formato: argon2id, bcrypt `$2a$/$2b$/$2y$` (`bcryptjs` 3.0.3, versión exacta; rechaza contraseñas de más de 72 bytes en lugar de truncarlas), PBKDF2 PHC (`sha256`/`sha512`, con o sin `i=`, base64 estándar o adaptado de passlib) y scrypt PHC, con `node:crypto` asíncrono y `timingSafeEqual`. Topes anti-DoS (bcrypt ≤ 15; PBKDF2 1000 a 2.000.000; scrypt `ln` ≤ 20, `r` ≤ 32, `p` ≤ 16 y memoria `128·N·r` ≤ 1 GiB; Argon2id `m` ≤ 256 MiB); forma desconocida o fuera de rango = `false`, nunca excepción. Exporta `legacyHashFormat` e `isAcceptedImportHash`. `needsRehash` ya era `true` para todo lo no vigente y el login existente (`internal-identity.source.ts`) reescribe a Argon2id sin renovar `passwordChangedAt` (test con un hash PBKDF2 real de punta a punta).
  - **`POST /v1/admin/tenants/:tenantId/users/import`.** Permiso `users:import` (lo cubre `users:*` del rol `admin`; no hizo falta migración ni tocar `ADMIN_PERMISSIONS`), step-up, tope de 1000 filas, `dryRun`, transacción por lote con `createMany`, evento `user.created` (`origin: "import"`) por usuario, auditoría `USERS_IMPORTED` solo con conteos (es/en/pt). Por fila: `skipped` si ya existe o se repite (nunca pisa), `rejected` con motivo cerrado (correo, teléfono, hash, regla de email del tenant, roles). Consola: sección **Importar usuarios** en Usuarios (JSON, simulación por defecto, resultado) con i18n es/en/pt y test. Docs: 4b.5.0, 3 (`BODY_LIMIT_BYTES`), 6 y la nueva sección 12.11 "Migrar usuarios desde otro sistema" (Django y Spring Security).
  - **`session.revoked`.** Todos los caminos de revocación pasan por `SessionService`, que ahora exige un `reason` y emite el evento en la misma transacción (outbox), una vez por sesión realmente revocada: `user` (self-service y "cerrar las demás"), `admin` (desactivar o borrar), `logout` (RP-initiated y BFF), `reuse_detected` (código y refresh), `password_changed` (cambio y reset), `token_revoked` (RFC 7009) y `consent_denied`. Payload `{ sessionId, userId, clientId?, reason, at }` sin IP ni user-agent. Catálogo, selector de eventos de la consola (es/en/pt) y capítulo 14.
  - **`FEDERATION_BINDING_MISMATCH`.** El desajuste de la cookie de binding, antes solo en el log, es un evento de auditoría (`federation.binding-mismatch`, `denied`, actor `anonymous`) con `source` e `interaction` y sin valor ni hash de cookie ni `state`; textos es/en/pt, test e2e y capítulo 12.
  - Recortes explícitos: (1) `username` no se guarda (el login es por correo; solo sirve de correo si no hay `email`) y `phone` se valida pero **no se guarda** porque `User` no tiene el campo; (2) los roles importados se resuelven por nombre y solo pueden ser **no privilegiados** y concedibles por quien importa (sin maker-checker); (3) `session.revoked` no cubre las sesiones de navegador SSO (no tienen `sid` público) ni la expiración natural; (4) los tests de integración con PostgreSQL real no se corrieron en este equipo (la importación se probó con el fake de Prisma del repo).

- [x] 20b — **Login nativo sin navegador para apps móviles propias (API JSON), con `id_token` de Google y Apple.**
  - **Sin ROPC.** No se agrega `grant_type=password`: `POST /v1/native/login/start|:flow/password|mfa|terms|terms/decline|federated` avanza la **misma interacción** de `/authorize` (`InteractionService`, `MfaFlowService`, validador de `AuthorizeRequestService`) marcada `native` en sus params, y al terminar emite el authorization code con `AuthorizationCodeIssuer.issueNative` (mismo `claim` atómico, código atado a PKCE S256 y `redirect_uri`) que la app canjea en `/oauth2/token`. `claim` ahora exige que el canal coincida: una interacción nativa no se cierra por `/authorize/resume` ni una de navegador por la API nativa.
  - **Quién.** Solo clientes `native` + `trustedFirstParty`, activos, con tenant activo y sin `requireConsent`; cualquier otro (incluido inexistente) es `403 unauthorized_client` auditado (`native.login.start`). `flow_id` = id opaco de la interacción (256 bits, HMAC en la base) ligado al `client_id` en cada paso; 5 intentos fallidos por paso cierran el flujo (reusa `mfaAttempts`); sin cookies (no hay SSO en `finishLogin` nativo) y por eso CSRF/CORS no aplican; `prompt=none` = `login_required`, `consent`/`select_account` = 400. Errores `{error, error_description}` con texto fijo (`NativeLoginError` + filtro global para `/v1/native/*`: `invalid_grant` 401, `captcha_required` 403, `mfa_enrollment_required` 403, `temporarily_unavailable` 429 con `Retry-After`).
  - **Contraseña, MFA y términos.** Contraseña por `InteractionService.login` (captcha con escalada por `CaptchaGuard`/`RequireCaptcha("login")`, bloqueo por IP, política de login, rehash, auditoría); MFA `totp`/`otp`/`recovery` con `send_otp` (WebAuthn y enrolamiento **fuera** del flujo nativo, documentado); términos con versión exacta (`accept: [{id, version}]`) y `decline`. Auditoría con `origin: "native"` en el detalle de `LOGIN_*` y `MFA_VERIFY*` (clave nueva `origin` en el catálogo, sin cambio de textos).
  - **Federación nativa.** `NativeFederationService` verifica el `id_token` con la JWKS de la fuente y el verificador del core (no se agregó `jose` al runtime: es el mismo que usa el callback web; rechaza `none` y simétricos): `iss` (Google también `accounts.google.com`), `aud` ∈ nueva config `nativeClientIds` (validada en `providerConfigProblems`, editable con la API de administración y la consola es/en/pt), `exp`/`iat`/`nbf` con el skew, `hd`, `nonce` ligado al flujo (`federation_nonce` derivado por HMAC, sin estado extra; Google literal, Apple SHA-256 hex) y anti-replay por hash del token en `JtiService` (TTL = exp). El tramo posterior es el **mismo** que el callback web: se extrajo `FederationService.loginWithClaims` (JIT, `linkByVerifiedEmail`, MFA, auditoría) y lo usan ambos.
  - Tests: `test/e2e/native-login.e2e-spec.ts` (27 casos: cliente web/no confiable/inexistente → 403, PKCE, prompt, code → `/token`, ROPC inexistente, credenciales genéricas, tope de intentos, flujo ajeno o de navegador, MFA, términos, captcha, Google válido + JIT, aud/nonce/exp/firma/iss/hd, replay, Apple con SHA-256) y casos de `nativeClientIds` en `federation-provider.spec.ts`. Docs: 4a (secuencia, errores, curl), 4b (`nativeClientIds`) y 10.9.5 (cuándo elegir cada variante, `NativeAuthService` en Dart solo texto).
  - Recortes: (1) sin discovery: el repo no tiene extensiones propias en la metadata, el endpoint se conoce por configuración; (2) no hay paso `identify` (revelaría si la cuenta existe), `next` es siempre `password`; (3) WebAuthn como segundo factor y enrolamiento de factores quedan en el flujo de navegador; (4) `username` es el correo; (5) los tests contra PostgreSQL real no se corrieron en este equipo (fake de Prisma del repo).

- [x] 20c — **Atestación de app (Play Integrity en Android, App Attest en iOS) para el login nativo.**
  - **Config por cliente.** Columna `client.attestation` (JSONB, migración `20270103000000_client_attestation`, nula = `off`) con `{ mode: off|shadow|enforce, android?: { packageName, certSha256[], requireDeviceIntegrity, requirePlayRecognized }, ios?: { teamId, bundleId, environment } }`. Validación estricta en la API de administración de clientes (`attestation`, `null` la quita, 422 con razones cerradas, solo nativos; huellas normalizadas), auditoría `CLIENT_ATTESTATION_CHANGED` y formulario en la consola (Credenciales del cliente nativo de confianza, es/en/pt, test). Parseo tolerante al leer (`parseAttestation`): lo inválido cae a `off`, nunca a `enforce` a medias.
  - **Desafío y prueba.** `start` devuelve `attestation: { required, challenge }`; el desafío es un HMAC del flujo (`OpaqueKind native-attest-challenge`, sin estado). La prueba va en el campo `attestation` del cuerpo o en la cabecera `Guardian-App-Attestation` de `/password` y `/federated`; es de un solo uso (token de Play Integrity en `JtiService`, contador creciente en iOS).
  - **Android.** `PlayIntegrityService`: JWT RS256 de la cuenta de servicio (archivo o variable `PLAY_INTEGRITY_SERVICE_ACCOUNT_FILE|JSON`) → token OAuth2 cacheado → `decodeIntegrityToken` por `OutboundService` (allowlist). Veredicto: paquete, nonce, ≤ 5 min, `PLAY_RECOGNIZED`, huella del certificado y nivel de integridad.
  - **iOS.** `app-attest.ts` puro, con `node:crypto` y `isoCBOR` de `@simplewebauthn/server/helpers` (sin dependencias nuevas): cadena `x5c` a la raíz de Apple embebida (`apple-root.ts`, con huella verificada por test), nonce de la extensión `1.2.840.113635.100.8.2`, `key_id`, `rpIdHash`, contador 0 y `aaguid`; aserciones con firma ECDSA y contador estrictamente creciente actualizado de forma atómica. Tabla nueva `app_attest_key` (solo clave pública).
  - **Resultado.** `enforce`: prueba ausente o mala = `403 attestation_failed` genérico (el motivo solo en la auditoría `APP_ATTESTATION_FAILED`, es/en/pt); Google caído o sin cuenta de servicio = `503 temporarily_unavailable` (fail-closed). `shadow`: se audita y se sigue. Un rechazo en `enforce` cuenta como intento fallido del flujo.
  - Tests: unitarios de config, `app-attest` (CA de prueba construida en DER a mano en `test/support/app-attest-fixtures.ts`, 7 defectos, assertion), `play-integrity.service` (Google simulado: ok, paquete, nonce, viejo, certificado, integridad, 400/403/429/red/sin cuenta, caché del token), catálogo de auditoría y e2e (`native-attestation.e2e-spec.ts`: off, shadow, enforce sin prueba, attestation + aserciones con contador, contador repetido, desafío de otro flujo, replay, cabecera, Android simulado) y de clientes admin. Docs: 4a (sección y mermaid), 4b, 3, 10.9.5 (cómo obtener el token, solo texto).
  - Recortes: (1) `app_attest_key` es tabla operativa sin columnas estándar ni trigger de auditoría de datos (el contador cambia en cada aserción), como las del outbox; (2) ~~el contador se guarda como `INTEGER`~~ (corregido en 20d: `BIGINT`, tope 2^32-1); (3) no se valida el `receipt` de App Attest ni se consulta el riesgo de Apple; (4) Play Integrity usa el veredicto estándar (sin `deviceAttributes` ni `accountDetails`); (5) la prueba se pide solo en el paso de credenciales, no en MFA ni términos; (6) los tests contra PostgreSQL real no se corrieron en este equipo (fake de Prisma del repo) y la verificación con un dispositivo y una cuenta de Google reales queda pendiente.

- [x] 20d — **Contador BIGINT, notificaciones de Apple, interacción ligada al navegador, cabos de términos y verificación de CI.**
  - **App Attest.** `app_attest_key.counter` pasa a `BIGINT` (Prisma `BigInt`) editando la migración `20270103000000` (aún sin desplegar); el código acepta hasta 2^32-1 (uint32) y rechaza más. Test con contador > 2^31-1.
  - **Notificaciones server-to-server de Apple.** `POST /v1/federation/apple/notifications/:source` (`AppleNotificationsService`): JWS verificado con la JWKS de la fuente y el verificador del core (RS256/ES256), `iss` de Apple, `aud` ∈ `clientId`/`audiences`/`nativeClientIds`, `iat` ≤ 24 h, `events` como texto JSON. `consent-revoked` y `account-delete` desvinculan la identidad (`identitySourceId` y `externalId` a nulo) y revocan **todas** las sesiones del usuario con el motivo nuevo `federation_revoked` (`session.revoked`); la sesión no guarda su fuente, así que se revoca por usuario (falla cerrado). El usuario local **no se borra** (decisión documentada); `email-*` solo audita. Idempotente por `jti` o hash del JWS (`JtiService`), `@Throttle(STRICT)`, 200 con firma válida aunque el `sub` no exista, 400 inválida, 404 fuente no Apple. Auditoría `FEDERATION_APPLE_NOTIFICATION` (es/en/pt, sin `sub` ni correo). Tests: `apple-notifications.spec.ts`, `apple-notifications.e2e-spec.ts` (JWKS local; consent, delete, email, sub inexistente, replay, aud nativo, firma/iss/aud/iat/cuerpo, 404, 429).
  - **Interacción ligada al navegador (todos los métodos).** `GET /oauth2/authorize` (y PAR, SSO y `begin` de device) fija `__Secure-gd_ix_<sha256(id)[0..12]>` (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age` = TTL); la fila guarda el HMAC (`oauth_interaction.browser_binding_hash`, migración `20270104000000`, `OpaqueKind interaction-binding`). `InteractionBindingGuard` (a nivel de clase en `InteractionController` y `MfaInteractionController`, antes de CSRF y captcha), `FederationService.start` y `resume` llaman a `InteractionService.assertBrowser`: comparación en tiempo constante, 404 de interacción expirada y auditoría `INTERACTION_BINDING_MISMATCH` (es/en/pt, sin valores). Nativas exentas; fila sin hash = rechazo (fail-closed); `resume` borra la cookie. login-ui no cambió (rutas relativas). Tests: `interaction-binding.e2e-spec.ts` (12 pasos sin cookie / con la de otra interacción, flujo completo, SSO silencioso, `prompt=none`, fila sin hash) y un «navegador» común en `test/support/browser-jar.ts` registrado en `setupFiles` (unit e integración) para no tocar los ~60 e2e existentes.
  - **Cabos de términos (19d).** login-ui: `ConsentScreen` navega a `/terms` si `step: "terms"`; los avisos no bloqueantes que antes se perdían ahora se difieren (`oauth_interaction.notice_pending`) y `POST …/terms` responde `next: "notice"` una sola vez. Tests en `terms.test.tsx` y `legal-terms.e2e-spec.ts`.
  - **CI.** `ci-node.yml` (job `integration`) corre `prisma migrate deploy` contra PostgreSQL 17 real (todas las migraciones, incluidas `20270103` y `20270104`) y luego `test:integration`, que incluye `migrations.int-spec.ts` (todas aplicadas y terminadas); se agregó la verificación de `counter` BIGINT y `browser_binding_hash`, y `browser-jar` en `vitest.integration.config.mts` (los e2e `oauth-authorize` y `oauth-advanced` corren ahí contra la base real).
  - Docs: 04a (endpoint, cookie), 05 (5.3 binding, 5.8 Apple, 5.20), 06, 12.9 (cookie de interacción y URL en Apple Developer), 14 (`federation_revoked`).
  - Recortes: (1) las sesiones se revocan por usuario, no por fuente; (2) no se modela el relay de correo de Apple (`email-*` solo audita); (3) las interacciones en vuelo al desplegar se rechazan y se reinician; (4) la cookie exige que login-ui llame al issuer desde el mismo sitio; (5) los tests contra PostgreSQL real (CI) no se corrieron en este equipo.

- [x] 20e — **Cabos sueltos de consola y API admin.**
  - **MFA por rol en pantalla (18a).** `RoleMfaForm` (Roles → permisos de un rol, con `tenants:update`): modo y factores permitidos del rol, por el PATCH del tenant tocando solo `mfa.roles[<rol>]` (`withRoleMfa` pura; `__proto__` ignorado; vacío quita la entrada). El modelo real es modo + factores permitidos (no hay «factor obligatorio» suelto). i18n es/en/pt; test `roles-mfa.test.tsx`.
  - **Allowlist de recursos de un cliente existente (18b).** El PATCH ya admitía `audiences`; se agrega la auditoría `CLIENT_RESOURCE_ALLOWLIST_CHANGED` (es/en/pt; solo si la lista cambia, aunque se reordene; el diff se calcula contra una copia previa, no contra la fila editada) y la consola `ClientAccessForm` (casillas de recursos activos + audiencias sin recurso registrado, que se conservan). Tests: consola `client-access.test.tsx` y e2e en `admin-oauth-clients`.
  - **Permisos de clientes M2M (18b).** Migración `20270105000000_client_permissions` (`client_resource_permission`, columnas estándar y trigger como `role_resource_permission`; modelo `ClientResourcePermission`), API `GET /resources/:id/client-grants` y `PUT /resources/:id/clients/:clientId/permissions` (`resources:read|update`, step-up, auditoría `admin.resources.grant-client`; exige `client_credentials` y el recurso en las `audiences` del cliente; clave fuera del catálogo = 422). `ResourceClaimsService`: en `client_credentials` el claim `permissions` sale de lo ASIGNADO al cliente ∩ catálogo vivo y solo si el recurso está en su allowlist; **sin asignación, vacío** (cambio de comportamiento: antes los scopes se leían como permisos). El `scope` solo acota. Consola: `ResourceClientGrants` en el detalle del recurso. Tests: e2e de la API (step-up, BOLA, 422, reemplazo, auditoría) y del token (`resources-permissions`), consola `resource-client-grants.test.tsx`. Decisión documentada en 04b.22: **no hay permisos directos a usuarios** (se usa un rol por usuario) por auditoría y revisión por rol.
  - **`trustedFirstParty` editable y espejo de validación (19b).** El PATCH ya lo admitía y lo auditaba (se fijó el diff contra copia previa); la casilla está en `ClientAccessForm`. Nuevo `GET /clients/rules` (`{ production }`, `clients:read`): la consola (`redirect-rules.ts` + `useServerProduction`) aplica la regla del servidor para web (http a loopback solo fuera de producción; por defecto asume producción) y se alineó el espejo nativo con `redirect-uri.ts` (caracteres de control, `http://user@localhost`). `redirect-parity.test.tsx` repite las tablas del `redirect-uri.spec.ts` del servidor.
  - **Fuentes de federación (19c).** Edición en consola de una fuente de plantilla (`PresetFields` con valores actuales; `editedConfig` pura): config no secreta precargada, `nativeClientIds` (20b) incluido y secreto de solo escritura (vacío conserva, escrito reemplaza = rotación del `.p8`; la API no admite referencias `secretEnv`/`secretFile`, que son solo del seed). `IdentitySource` de la consola ahora lee `config`. login-ui: con dos o más fuentes del mismo proveedor el botón agrega el nombre ("Continuar con Google (Cuenta corporativa)", es/en/pt); una sola mantiene el texto de marca. Tests: `sources-edit.test.tsx` y `account.test.tsx`.
  - Docs: 04a (permisos M2M), 04b (secciones 17 y 22), 06 (Roles, Clientes OAuth, Recursos, Identidades, login).
  - Recortes: (1) ~~las fuentes sin plantilla se siguen editando solo por API~~ (resuelto en 20f); (2) ~~no hay vista de «qué permisos tiene este cliente» desde el detalle del cliente~~ (resuelto en 20f); (3) el espejo `production` falla cerrado (asume producción hasta leerlo); (4) `prisma format` realineó columnas de modelos que ya estaban desalineados (ruido en el diff de `schema.prisma`).

- [x] 20f — **Cierre de cabos sueltos de la oleada 20.**
  - **Consola — fuentes sin plantilla (20e).** `SourceGenericFields` + `source-generic-model` (puro): OIDC genérico, LDAP y verificador remoto con los campos que valida `configProblems` del servidor; el secreto es de solo escritura (vacío conserva), las claves fuera del esquema (`jwks`, `claimMapping`) se conservan, un booleano apagado no agrega la clave, el método de autenticación del token endpoint es un `Select` cerrado y el verificador remoto rota su clave compartida (`rotateSecret`, se muestra una vez con `SecretOnce`). 5 tests nuevos (`sources-generic.test.tsx`).
  - **Consola — permisos asignados de un cliente (20e).** `GET /v1/admin/tenants/:tenantId/clients/:clientId/resource-permissions` (`clients:read`, agrupa por recurso, excluye borrados lógicos, acotado al tenant; `ClientResourcePermissionsView`) y `ClientPermissionsView` (solo lectura, solo con `client_credentials`). Spec del servicio con Prisma simulado. i18n es/en/pt.
  - **Java — `WebhookVerifier` (18c).** `io.github.josepanz.guardian.core.webhook` (core, Java 8): mismo orden que `verifyWebhook` de Node (firma GRS-1, `Guardian-Event-*` firmadas, forma del sobre con el `Json` del core, dedupe por `id`), comparación en tiempo constante (`Grs1Key`), `WebhookEventStore`/`MemoryWebhookEventStore`, `VerifiedWebhook`. 11 tests JUnit con una entrega **firmada por el código Node** (`signRequest`, clave `0x07×32`): válida, cuerpo/ruta/método/cabecera alterados, reloj, kid, cabeceras sin firmar, replay, firma inválida que no consume el nonce, duplicado, store caído. `GuardianAuthzTest` en los starters Boot 2 y Boot 3 (permisos de recurso: exacto, comodín, otro recurso, SHADOW/OFF).
  - **Métricas del despachador (18c).** `WebhookMetricsService` sobre `@opentelemetry/api` (punto único `core/telemetry/meter.ts`): `guardian.webhook.deliveries` (`outcome`, `reason`), `.attempts` (`result`), `.attempt.duration` (ms) y los gauges `.pending` y `.oldest_pending_age` (solo en réplicas que despachan). Etiquetas de conjuntos cerrados (nunca endpoint, tenant ni URL). Con `OTEL_ENABLED=true` el SDK las exporta por OTLP (default del `NodeSDK`) o Prometheus (`OTEL_METRICS_EXPORTER`). Tests unitarios + un caso en el e2e del despachador. Docs 12 y 14.
  - **Ejemplos sin librerías (18e).** PHP 8.2 con solo `openssl` (JWKS → SPKI DER a mano, ES256 R‖S → DER, `alg` atado al tipo de clave, caché con refresco limitado, receptor de webhooks con `hash_equals`, `tests/run.php`); resource server de Spring Boot 3.4.1 (`docs/examples/spring-resource-server`, `aud`, `permissions` con comodín, `JwtDecoder` mockeado); pruebas de Java (JUnit 5.11.4, 8), .NET (xUnit 2.9.3) y Dart (13 nuevas); jobs `php`, `flutter` y `spring-resource-server` en `docs-snippets.yml` (`setup-php` 2.41.0 y `flutter-action` v2.14.0 fijadas por SHA), `mvn test` y `dotnet test`. El test `no-libs-sync` ahora cubre `docs/examples/` y exige un fragmento `php`.
  - **Flutter (19e).** Job `flutter`: proyecto mínimo con `flutter create`, las tres dependencias con versiones exactas, `flutter_login.dart.txt` copiado como `lib/flutter_login.dart`, `flutter analyze --no-fatal-infos` con Flutter 3.44.8 (corrido localmente: 0 errores, 1 info de estilo).
  - **Seed (19e).** `oauthClients` del `seed.json` (`seed-oauth-clients.ts`): `web` (confidencial), `spa`, `native` (propio de confianza, `com.example.app:/callback`) y `m2m` (permisos de recursos declarados en `resources`); validación con `clientProblems` de la API admin; secreto por `secretEnv`/`secretFile` con formato `gcs1_`, sin secreto el cliente se omite; solo crea y nunca amplía un M2M existente. Ejemplo en `deploy/k8s/components/seed/secret.example.yaml`; docs 01.
  - **Docs.** 3.20 `TRUSTED_PROXIES` por plataforma (Render, Fly.io, Railway, Heroku, Cloud Run, Azure App Service, AWS ALB, Cloudflare): cabecera, si publica rangos, receta de medición con un echo y patrón seguro; 04b, 06, 08, 10.8.9/10.8.10, 14.10.
  - **Estado de los cabos de `cabos-sueltos.md`:** todos resueltos o con decisión documentada (ver la tabla del informe de cierre y los recortes tachados arriba). Decisiones: permisos directos a usuario = **no** (se usa un rol); self-service y device grant sin nivel cliente = **por diseño**; `applicationType` de un API Client siempre `web` = **por diseño**.
  - Recortes: (1) **PHP y .NET no se pudieron ejecutar en este equipo** (sin toolchain): los valida `docs-snippets` en CI (la lógica DER/ASN.1 de PHP se contrastó con `cryptography` en un port equivalente, y el vector del webhook con Node y Java); (2) el job de Spring usa Maven en CI, localmente se corrió el mismo código con Gradle y las mismas versiones; (3) el seed de clientes exige un secreto con formato `gcs1_` generado aparte (no hay generador en el seed); (4) las métricas no tienen etiqueta por endpoint a propósito (cardinalidad): el detalle por endpoint sigue en el panel y en SQL.

## Oleada 21 — Despliegue en cualquier plataforma (rama `feat/w21-despliegue`)

- [x] 21a — **Eventos `user.disabled`, `user.enabled` y `role.changed`; blueprint de Render y tag de imagen automático.**
  - **Eventos reales (no alias).** `user.disabled` / `user.enabled` (`id`, `reason`, `at`) se emiten ADEMÁS de `user.updated`, solo ante un cambio real de estado: hoy el único camino que cambia `status` es la administración (`PATCH users/:id` → `reason: "admin"`; borrar un usuario activo → `user.disabled` con `reason: "deleted"`; restaurar lo deja `disabled` sin evento nuevo). No hay bulk, importación, JIT ni inactividad que cambien el estado (verificado en el código). `role.changed` (`id` público, `name`, `change`: `created|updated|deleted|restored`, `permissions` resultantes leídas dentro de la transacción, `at`; sin usuarios): crear, editar, reemplazar permisos, borrar, restaurar, y el **MFA por rol** (vive en `settings.mfa.roles` del tenant, por nombre de rol: `PATCH tenants/:t` emite `updated` por cada rol cuya política difiere, con `AdminRolesService.emitRoleChanged`). Comodín `role.*` en `WILDCARDS`. Se agregó `ClockService` a `AdminUsersService` y `AdminRolesService` a `AdminTenantsService`; las ediciones de rol y de tenant pasaron a transacción para el outbox.
  - Consola: selector de eventos con `user.disabled`, `user.enabled`, `role.changed` y `role.*` en es/en/pt. Docs: 14.3 (tabla, ejemplos, receta de resincronización de permisos en una app consumidora) y 4b.
  - **Render/Fly.** `render.yaml` y `fly.toml.example` usan `ghcr.io/josepanz/guardian-standalone:<versión>` y suman `TRUSTED_PROXIES` (`sync: false`, medirlo según 3.20; vacío = IP compartida). `scripts/set-version.mjs` reescribe el tag solo en versiones estables y solo los tags `x.y.z` (render, fly y `newTag` de `deploy/k8s/**/kustomization.yaml`; `beta`, `next` y `set-by-deploy` no se tocan); `release.config.cjs` los incluye en los assets del commit de release y `promotion-gate.yml` los acepta como "de release" solo si cambia la línea del tag. Prueba: `node --test scripts/set-version.test.mjs`.

- [x] 21b — **Despliegue en cualquier plataforma (Helm, compose, PaaS, docs).**
  - **Chart `deploy/helm/guardian`** (topologías `split` y `standalone`). Tag de imagen por defecto = `appVersion` (`latest` rechazado en el helper y en `values.schema.json`), `resources` con defaults, no root + `readOnlyRootFilesystem` como en kustomize, HPA opcional (solo split), PDB solo con más de una réplica, NetworkPolicy opcional (solo los pods del release), ingress opcional con `className` (traefik para k3s, nginx) cuyos hosts salen de las URL públicas con `urlParse` (en split, tres hosts distintos o falla), Redis externo (`redis.enabled`; **falla** si el servidor tiene más de una réplica o `maxReplicas` mayor a 1 sin Redis), ExternalSecret opcional, `values.schema.json` (rechaza claves desconocidas), `NOTES.txt` y README. Secretos por prioridad `existingSecret` > `externalSecret` > `create` (con advertencia en NOTES); master key por archivo por defecto y `env` exige `allowEnvInProduction`; `TRUSTED_PROXIES` vacío por defecto. Split: migración como Job hook `pre-install,pre-upgrade` (Secret y ExternalSecret hook con peso `-10`; el Job usa el ServiceAccount `default` porque el del chart aún no existe); seed opcional como hook `post-install`. Standalone: `MIGRATE_ON_START`, `HOME=/tmp` y emptyDir en `/tmp` para la CLI de Prisma con el filesystem de solo lectura, startupProbe de 5 minutos.
  - **Versión:** `Chart.yaml` `version` y `appVersion` los mantiene `scripts/set-version.mjs` (solo estables y solo si hoy son `x.y.z`), `release.config.cjs` lo incluye en los assets, `promotion-gate.yml` lo acepta como «de release» solo si cambian esas dos líneas, y `scripts/set-version.test.mjs` lo cubre (también el tag de `compose.standalone.yaml`). Los templates de Helm van en `.prettierignore`.
  - **CI (`ci-deploy.yml`):** job `helm` (sin gate: helm y kubeconform bajados como binarios con `sha256sum -c`, sin actions de terceros; `helm lint --strict` de los cuatro valores de prueba, siete casos que **deben fallar** al renderizar, `helm template` de split, standalone y split con HPA y ExternalSecret, y `kubeconform -strict` contra Kubernetes 1.35.0 sobre el chart y los tres overlays de kustomize) y job `kind-smoke` (con el gate `!cancelled() && heavy != 'false'`): kind v0.33.0 con el nodo `v1.35.8` pineado por digest, imagen standalone construida del código y cargada al cluster, Postgres `17.6-alpine` pineado, `helm install --wait`, `/health/ready`, discovery OIDC, `readOnlyRootFilesystem` comprobado y reinicio (migración idempotente). El paso `static` valida también `compose.standalone.yaml`.
  - **`deploy/docker/compose.standalone.yaml`** (standalone + Postgres con digest, healthchecks, `mem_limit`, solo lectura, master key y contraseña del admin como secretos por archivo; la contraseña de la base va en `.env` porque la URL la necesita) y `compose.standalone.env.example`; `docker run` mínimo en la guía.
  - **PaaS:** Railway y Koyeb sin archivo (pasos en `deploy/paas/README.md`; Koyeb con la CLI, banderas contrastadas con su referencia publicada; no ejecutado contra las plataformas). Netlify, Vercel, Cloudflare Pages y serverless documentados como «no sirven para el servidor».
  - **Docs:** `docs/guide/01-instalacion.md` con «Elegí tu plataforma» (tabla de decisión, requisitos comunes, camino rápido con mermaid), «Una imagen: docker run y compose», «Kubernetes con Helm» (incluye k3s, Rancher, RKE2, cert-manager) y «Estáticos en Netlify, Vercel o Cloudflare Pages»; fila de Kubernetes en 3.20 y entradas en el índice.
  - **Sin validar localmente:** el humo en kind (no hay Docker daemon ni Kubernetes en la máquina de desarrollo): la hipótesis `HOME=/tmp` + emptyDir con `readOnlyRootFilesystem` y migración al arrancar se confirma en ese job; tampoco se corrió `docker compose up` ni se aplicó el chart a un cluster real.

- [x] 21c — **Publicación en registros públicos (apagada por defecto).**
  - **npmjs:** job `publish-npmjs` en `release.yml`, solo con `vars.PUBLISH_NPMJS == 'true'` y secreto `NPM_TOKEN` (falla con mensaje si falta). Reescribe `publishConfig` en el árbol del job (registry npmjs, `access: public`; el repo sigue apuntando a GitHub Packages) y publica los seis `node/packages/*` con `--access public --provenance --tag <canal>`; las apps son `private`. Los seis `package.json` ya tenían `repository`, `license`, `files`, `exports` y README. La publicación en GitHub Packages no cambió.
  - **Maven Central (Central Portal):** sin plugin de terceros: staging local `CentralStaging` en el convention plugin + tarea `centralBundle` (zip con firmas y checksums) y subida con la API REST `publisher/upload` (`AUTOMATIC`) con espera del estado. Plugin `signing` con clave en memoria (`SIGNING_KEY`/`SIGNING_PASSWORD`, o `-PsigningKey`), **no obligatoria** sin clave; POM con `developerConnection` e `issueManagement`. Sources y javadoc ya existían. Job `publish-maven-central` con `PUBLISH_MAVEN_CENTRAL` y cuatro secretos.
  - **Chart OCI:** job `publish-chart` (todos los canales): helm 4.3.3 con checksum, `helm package --version/--app-version` = versión del release, `helm push oci://ghcr.io/<owner>/charts` y firma cosign keyless (mismo patrón que las imágenes).
  - **Docs:** `docs/PUBLICACION.md` (checklist del dueño, irreversibilidades, instalación por registro, visibilidad de ghcr), enlazado desde README, guía (índice) e install-node/java.
  - **Sin validar:** las subidas reales a npmjs, Central Portal y ghcr; el nombre del campo `deploymentState` y el endpoint `status` del portal se tomaron de su documentación pública sin ejecutarlos.

- [x] 21d — **Kit de pentest para el equipo dueño (antes de desplegar).**
  - **Docs (`docs/security/pentest/`).** `ALCANCE.md` (objetivos, fuera de alcance, entornos, reglas de enfrentamiento, cuentas de prueba con el seed, datos ficticios, plantilla de reporte con CVSS 4.0, criterio de salida), `CHECKLIST-ASVS-L2.md` (ASVS 5.0 nivel 2 por tema: 141 filas, 120 cumple, 8 parcial, 0 no cumple, 12 a verificar, 1 N/A, cada una con evidencia `archivo:línea` o test; la numeración fina de 5.0 no se copió ítem por ítem) y `PLAN-DE-PRUEBAS.md` (38 casos `PT-01`..`PT-38` con prioridad, pasos, herramienta, resultado esperado y test automático existente). Enlazado desde `SECURITY.md`, `README.md`, el índice de la guía y 12 (operación).
  - **Automatización.** `.github/workflows/pentest.yml` (`workflow_dispatch` + semanal, nunca por PR; permisos mínimos, SHA ya usados en el repo, `timeout-minutes`, `concurrency`): job `stack` (imagen `standalone` construida desde el código con `deploy/docker/compose.pentest.yaml`, secretos efímeros con `add-mask`, SMS apagado, Mailpit aislado, seed del admin; `scripts/pentest-api-checks.mjs`; ZAP baseline `zaproxy/zap-stable:2.17.1@sha256:d0fa70b1…` sobre las dos SPA con `.zap/rules.tsv`; reportes HTML/JSON como artefacto) y job `red-team` (batería del captcha en proceso: usa la app en memoria y no admite un objetivo externo).
  - **`scripts/pentest-api-checks.mjs`** (Node, sin dependencias): 401/403 sin credenciales, con token basura y con JWT `alg=none` en 11 rutas de administración y autoservicio, métodos mutadores, cabeceras de la API, CORS (GET y preflight con origen ajeno), discovery (solo `code`, solo S256, sin `password`/`implicit`, sin `none`/HS*), JWKS sin material privado, `grant_type=password` rechazado, errores sin pila, TRACE y CSP de las SPA. Probado localmente contra un servidor simulado (78 verificaciones), no contra guardian.
  - **Decisiones.** Sin OpenAPI estático (no hay `/docs-json` ni `openapi.json`): no se usa `zap-api-scan`. Sin SARIF (el script baseline de ZAP no lo ofrece). Sin `nuclei` ni `testssl` (el pipeline prueba por HTTP; TLS va a staging, caso PT-37). La imagen de ZAP se actualiza a mano (Dependabot no ve imágenes dentro de un workflow). El stack local y el de CI son el mismo (`compose.pentest.yaml`).
  - **Hallazgos honestos del checklist.** HIBP apagado por defecto, atestación en `off`/`shadow` no exige prueba, majors de dependencias ignoradas a propósito.
  - **Sin validar en vivo.** `pentest.yml` pasó `actionlint` pero no se ejecutó (sin Docker en el equipo de desarrollo): la primera corrida puede mostrar alertas de ZAP que haya que clasificar en `.zap/rules.tsv`; el override `compose.pentest.yaml` no se levantó nunca (la fusión de `depends_on` y el servicio `mailpit-pentest` se confirman en esa corrida); `pentest-api-checks.mjs` nunca corrió contra guardian real (los códigos 401/403 esperados salen de `route-permissions.e2e-spec.ts`); el digest de ZAP es el del índice multi-arquitectura de Docker Hub del 2026-12-22.

- [x] 21e — **Anti-SSRF por resolución DNS en la salida.**
  - **Código.** `common/ip-policy.ts` (clasificador puro, fallo cerrado: IPv4/IPv6, mapeada, NAT64, 6to4, Teredo, CIDR de excepción); `OutboundService` con `lookup` de pinning (resuelve, rechaza si CUALQUIER IP es no pública y devuelve solo las aprobadas: sin ventana de rebinding), literales IP y nombres internos rechazados antes de conectar, error `DESTINATION_NOT_ALLOWED`. El transporte pasó de `fetch` a `node:http(s)` (sin dependencia nueva; mismas garantías: sin redirecciones, timeout, tope de cuerpo).
  - **Quién usaba `skipAllowlist`:** el gateway de captcha (URL fija de config) y HIBP; no exime del bloqueo por IP. Fuera de `OutboundService`: LDAP (validación de forma + resolución justo antes de conectar; sin pinning porque `ldapts` no deja fijar el `lookup`), proveedores SMTP/Infobip de tenant (validación de forma al guardar), SMTP del operador y Redis (config del operador, NetworkPolicy). Emisores de confianza: no hacen fetch remoto.
  - **Config.** `OUTBOUND_ALLOW_PRIVATE_CIDRS` (vacía; validada; advertencia al arrancar); los helpers e2e habilitan el loopback por esta variable.
  - **Validación temprana.** Webhooks, fuentes LDAP/OIDC y proveedores SMTP/Infobip: 422 con razón cerrada.
  - **Tests.** Unit del clasificador (bordes de cada rango) y del lookup (rebinding, respuesta mixta), e2e de despachador y prueba de endpoint contra 127.0.0.1, 169.254.169.254 y privadas.
  - **Docs.** Guía 12.12 y 03; checklist V12 a "Cumple"; PT-22.

### Cierre de la Oleada 21 (21a–21e)

Hecho: eventos `user.disabled`/`user.enabled`/`role.changed` y blueprints con tag automático (21a); despliegue en cualquier plataforma con Helm, compose, PaaS y guía de decisión (21b); publicación opcional en npmjs, Maven Central y chart OCI (21c); kit de pentest y su automatización (21d); anti-SSRF por IP con pinning (21e).

**Sin validar en vivo en toda la oleada** (no hay Docker ni Kubernetes en el equipo de desarrollo; todo lo siguiente lo certifica el CI o una prueba manual del dueño): humo de `kind` con `HOME=/tmp` y `readOnlyRootFilesystem` (21b), `docker compose` de `compose.standalone.yaml` y de `compose.pentest.yaml`, Railway y Koyeb contra las plataformas reales (21b), subidas reales a npmjs, Central Portal y ghcr y el campo `deploymentState` del portal (21c), la primera corrida de `pentest.yml` y su `.zap/rules.tsv` (21d). El pentest en sí lo hace el equipo del dueño con este kit antes de desplegar; hasta que cierre con el criterio de salida de `ALCANCE.md` no se despliega.

### Recorrido de QA, responsive y arreglos de front (rama `fix/login-ui-idioma-enlaces`)

- [x] Recorrido Playwright completo (`node/e2e/walkthrough/`, ver capítulo 12): login-ui, Mi cuenta y admin-console en es/en, con capturas y chequeos de consola, HTTP e i18n.
- [x] "Ver diff" de la auditoría de datos se abre en un diálogo modal accesible (foco, Escape, cerrar).
- [x] `Cross-Origin-Embedder-Policy: credentialless` en las UIs (auth-server y nginx); el frame del captcha responde `Cross-Origin-Resource-Policy: cross-origin`.
- [x] "Crear una cuenta" solo se ofrece si el tenant tiene autoregistro (`registrationEnabled` en la vista de la interacción).
- [x] Responsive de admin-console y login-ui: sin scroll horizontal del documento en 390/768/1440 px, tablas con scroll contenido, menú en tira, objetivos táctiles de 44 px.
- [x] Reactivar y eliminar un tenant suspendido desde la consola: la guarda resuelve un tenant ajeno suspendido solo para `PATCH` con únicamente `status` (`tenants:update`) y `DELETE` (`tenants:delete`); el resto sigue en 404. Auditado; tests unit y e2e.
- [x] Autoregistro (`settings.registration.enabled`) con casilla en la edición del tenant (`registrationEnabled` en el PATCH y en la vista), es/en/pt.
- [x] Proveedor de notificaciones `console`: fuera de producción escribe en el log el destinatario enmascarado y el contenido del mensaje (OTP, enlaces); con la config de producción nunca escribe secretos.
- [x] Webhooks: la validación de la URL responde razones cerradas (`url.format`, `url.scheme`, `url.query`, `url.host`, `url.destination`) y la consola las muestra traducidas.
- [x] Aprobaciones con etiquetas legibles (es/en/pt) y el código como respaldo; "operando sobre" y los títulos de tablas muestran nombre y slug del tenant, no su id.
- [x] Login-ui: los enlaces de aviso en Mi cuenta tienen estilo de botón sin subrayado.
- [x] Avisos que se perdían al cerrarse el detalle (roles, API clients, rulesets de email, política de alias) ahora quedan visibles; la barra superior de la consola ya no se estira en pantallas cortas.
- [x] Segunda pasada del recorrido con matriz de cobertura (`D:\guardian-qa\recorrido\MATRIZ.md`): webhooks con receptor local, clientes OAuth de cada tipo, consentimiento y device flow, enrolado de TOTP por rol, recursos y M2M, emisores, consumers, API clients, reglas de email, captcha, legales, branding, claves de firma, aprobaciones con dos admins, permisos (carla y sin rol), Mi cuenta completa y exportaciones CSV.
- [ ] Verificar en la demo tras recompilar y reiniciar lo que la corrida anota como `pendiente-verificar-en-demo` (reactivar tenant, casilla de autoregistro, códigos en el log, razones de URL, etiquetas de aprobaciones, nombre del tenant, avisos).

## Oleada 22 (1.12.0)

### Cierre de QA y pentest

Corrige y documenta las observaciones O-1 a O-9 de [`security/pentest/RESULTADOS-2026-12-22.md`](security/pentest/RESULTADOS-2026-12-22.md) y los arreglos de UI del recorrido de QA.

- [x] O-7 — Maker-checker: aprobar y ejecutar van juntos. Si el ejecutor falla (p. ej. `slug` de tenant repetido, 409) el pedido vuelve a `pending` con `lastError` (código cerrado, sin datos del pedido) y `attempts`; se puede reintentar la aprobación o rechazar. El intento fallido se audita (`MAKER_CHECKER_APPROVAL_FAILED`, outcome `failure`). Migración `20270106000000_maker_checker_retry`. Test e2e del 409 por slug duplicado.
- [x] O-8 — Federación: un callback sin cookie de binding (o con la de otra transacción) ya no consume la transacción ni borra la cookie; el binding se verifica antes de consumir. Tests e2e actualizados (el dueño completa el login después del intento ajeno).
- [x] O-3 — Salida a red: una entrada de `OUTBOUND_ALLOWED_HOSTS` con puerto permite solo ese puerto y una sin puerto solo los puertos por defecto del esquema (80/443/389/636); el circuit breaker se aísla por tenant + función + `host:puerto` (con tope de memoria). `OutboundRequest` exige `purpose`; `assertHostAllowed` pasó a `assertUrlAllowed(url)`. Tests unitarios y e2e actualizados.
- [x] O-2 — Hashes heredados: tope de memoria de scrypt a 256 MiB y de bcrypt a costo 14 (`LEGACY_LIMITS`); Argon2id con parámetros fuera de tope no se verifica; limitador global de verificaciones heredadas (`LEGACY_HASH_MAX_CONCURRENCY`=2, `LEGACY_HASH_MAX_WAIT_MS`=2000) con el mismo error genérico de login y sin sumar fallo a la cuenta. El rehash a Argon2id tras login correcto ya existía (`needsRehash`). Tests en core y auth-server.
- [x] O-4 — Firma GRS-1: la query se canonicaliza con orden estable por nombre y los valores repetidos conservan su orden (antes se ordenaban por valor y invertirlos no invalidaba la firma). Cambiado en Node (`packages/core`), Java (`guardian-core`) y la referencia Python; vectores `grs1.json` regenerados; nota de compatibilidad en `spec/GRS-1.md` §7 (solo afecta a queries con claves repetidas).
- [x] O-6 — Seed: el cliente `m2m` sin `scopes` lleva como scopes las claves de sus permisos (antes `client_credentials` daba `invalid_scope`); test del parseo y del alta. Lo demás de O-6 es diseño y quedó documentado en la guía 01: el seed crea el tenant de plataforma (su admin recibe permisos de plataforma) y un admin de plataforma no aprueba pedidos de otro tenant si no es miembro (aislamiento).
- [x] O-1, O-5, O-9 y cierre del pentest — O-1 y O-5 quedan como riesgo aceptado con su justificación y mitigaciones (RESULTADOS y `SECURITY-MODEL.md` 5.1); O-9 anotada como limitación del IdP/LDAP de juguete (lo cubren `identity-sources.e2e-spec.ts`). `CHECKLIST-ASVS-L2.md` actualizada con los resultados de PT-03/14/16/17/25/26/27/31/33/37 (Cumple 128, Parcial 8, A verificar 4).
- [x] UI 9a — Historial de entregas de webhook: un 5xx del receptor guarda su estado HTTP real (`OutboundError.httpStatus`, `lastStatus`/`HTTP_500`) en vez de "NETWORK (0)"; la consola muestra "HTTP 500 · se reintenta" (es/en/pt) y "red" solo sin respuesta. Tests en auth-server y admin-console.
- [x] UI 9b — Roles con un permiso inexistente: 422 `ROLE_PERMISSION_INVALID` con razones `permission.unknown:<clave>` (antes 400 sin detalle); la consola elige los permisos del catálogo con casillas (agrupadas, con filtro y comodines rotulados; respaldo en texto sin `permissions:read`) y el error nombra cuál no existe. Tests e2e y de consola; walkthrough actualizado.
- [x] UI 9c — Mi cuenta (login-ui): "Cerrar sesión" va en su propio bloque (`.gd-account-logout`: margen, filete y ancho completo en móvil), ya no pegado a "Cambiar contraseña".
- [x] UI 9d — Mi cuenta: tras cerrar una sesión o las demás, la lista se actualiza al instante (las revocadas por la pantalla salen de inmediato y no reaparecen por una lectura atrasada) y se vuelve a leer del servidor. Tests con mock de lectura atrasada.
- [x] UI 9e — Auditoría de datos, diálogo "Diff del cambio N": estilo GitHub/GitLab (Antes en rojo suave y Después en verde suave con contraste AA en claro y oscuro, prefijo −/+, etiqueta por fila, resumen "N columnas cambiadas/añadidas/quitadas" con plural, null/vacío/ausente distinguidos, valores largos con ajuste y scroll, responsive). Tests de filas, plural, es/en/pt, texto sin HTML y contraste.

### Extensibilidad

Que los integradores extiendan guardian **sin modificar su esquema ni su código**, en tres niveles (capítulo [15](guide/15-extender-guardian.md)).

- [x] N1a — Atributos extensibles con esquema por tenant: columna `attributes JSONB NOT NULL DEFAULT '{}'` (con `CHECK` de objeto y 8 KiB) en `user`, `tenant`, `tenant_membership`, `client`, `role` y `resource_server`, y la tabla `attribute_definition` (clave `^[a-z][a-z0-9_]{0,39}$`, etiqueta es/en/pt, tipo `string|number|integer|boolean|date|enum|string_list`, `required`, `defaultValue`, `maxLength`, `min`, `max`, `pattern` RE2, `options`, `editableBy` admin|self, `pii`, `claim`; borrado lógico, restore, auditoría y único parcial por clave viva). Migraciones `20270107000000_map_action_set_attribute` y `20270107000100_extensible_attributes` (da `attributes:*` a los `admin` existentes). El trigger de auditoría de datos ya muestra `attributes` en el diff y ahora **enmascara** (`***`) los campos `pii`.
- [x] N1b — Seguridad (cada punto con test): validación estricta contra la definición (422 `ATTRIBUTES_INVALID`, razones cerradas por campo, sin repetir claves no presentables), solo valores planos o listas de textos, topes (50 campos, 4 KiB por fila, 1000 caracteres, 50 ítems), claves prohibidas y reservadas, fusiones sin prototipo, RE2, filtro `attrKey`/`attrValue` parametrizado. Claims **solo bajo el namespace `ext`** (reservado), con allowlist (`GUARDIAN_MAPPED_CLAIMS_ALLOWED`) y scope; en el access token y `/userinfo`, no en el `id_token`.
- [x] N1c — API: `/v1/admin/tenants/:t/attribute-definitions` (`attributes:read|write`), `attributes` en usuarios, tenants, membresías (`PUT`/`PATCH`), clientes, roles, recursos e importación masiva; `GET`/`PATCH /v1/me` y `/v1/me/attributes` (solo `editableBy: self`); alta pública con `register-fields`; reglas `map` con `set_attribute`; evento `membership.changed` y `attributes` en `user.created|updated` y `role.changed`.
- [x] N1d — Consola y login-ui: pantalla "Atributos" (`admin-attributes`, catálogo de pantallas 7) con vista previa, formularios generados en cada entidad, CSV de personas con columnas `attr.<clave>` (exportación con `pii` enmascarado, importación con CSV), "Datos adicionales" en Mi cuenta y en el alta; es/en/pt con tests de paridad.
- [x] N1e — Librerías: `principalAttributes` y `attributeAs` en `guardian-core` (reexportados por express y nestjs), `sessionAttributes` en `guardian-react`, `Principal.attributes()` y lectores tipados en Java. `guardian-client` (cliente saliente) no expone perfil ni claims: no aplica.
- [x] N2 — Misma base: esquema `guardian_api` con vistas de solo lectura `users_v1`, `tenants_v1`, `memberships_v1`, `roles_v1`, `user_roles_v1`, `clients_v1`, `resources_v1` (solo columnas estables y no sensibles) y rol `guardian_reader` (`NOLOGIN`, idempotente, tolerante si el usuario de migración no puede crear roles). Migración `20270107000200_guardian_api_views`. Prueba de integración contra PostgreSQL real: columnas contratadas (instantánea), sin columnas sensibles, el rol no lee tablas internas, no escribe ni crea. Operación en [12.13](guide/12-operacion.md).
- [x] N3 — Base o servicio separado: patrón documentado (correlación por `sub`, webhooks firmados e idempotentes, M2M de permisos mínimos) y ejemplo ejecutable `node/docs-examples/examples/mirror-receiver.ts` con su prueba (entregas GRS-1 reales: replay, duplicados, desorden por `sequence`, fallo y reintento).
- [x] Docs y pentest — Capítulo 15 nuevo; 04a, 04b §25, 06, 08, 09, 12.13, 14 y 03 actualizados; caso **PT-39** en el plan de pruebas y `scripts/pentest-manual/m-attributes.mjs` (probado contra un servidor local: 79/79).
