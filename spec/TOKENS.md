# TOKENS — Tokens de acceso, refresh, cookies BFF, CSRF y CORS

Vectores: `spec/vectors/tokens.json`. Depende de GKD-1.

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Access token (JWT)

JWT firmado (RFC 7519, serialización compacta JWS de RFC 7515), con `typ: "at+jwt"` (RFC 9068).

- **Algoritmos:** ES256 por defecto; EdDSA y RS256 configurables por cliente o audience. Los vectores cubren ES256 y EdDSA.
- **Header:** `alg`, `kid` y `typ`. El header MUST NOT incluir `crit` (`UNSUPPORTED_CRIT`).
- **JWKS:** contiene la clave activa, la siguiente en estado `pending` (pre-publicada) y las retiradas mientras siga vivo algún token firmado con ellas.
- **Claims:**

| Claim                                     | Obligatorio | Notas                                                             |
| ----------------------------------------- | ----------- | ----------------------------------------------------------------- |
| `iss`, `aud`                              | sí          | `aud` es cadena o arreglo                                         |
| `sub`, `jti`                              | sí          |                                                                   |
| `exp`, `iat`, `nbf`                       | sí          | enteros (segundos Unix)                                           |
| `tid`, `client_id`                        | sí          | tenant y cliente                                                  |
| `sid`, `scope`, `amr`, `acr`, `auth_time` | no          | `sid` y `amr`/`acr`/`auth_time` cuando hay sesión de usuario      |
| `cnf`                                     | condicional | cuando el token está ligado por DPoP (RFC 9449) o mTLS (RFC 8705) |

- **TTL:** 5 a 15 minutos (excepción: los tokens de atestación de app, §1.3). **Modos:** `embedded` (permisos en el token) o `reference` (introspección RFC 7662), elegido por audience.

### 1.1 Verificación (orden obligatorio)

1. Tres partes; header y payload JSON (sin claves duplicadas), firma `b64u` estricto: `BAD_FORMAT`.
2. `crit` presente: `UNSUPPORTED_CRIT`.
3. `kid` en la JWKS: `UNKNOWN_KID`.
4. **El `alg` sale de la clave registrada, no del header:** `header.alg` MUST ser igual al `alg` de la clave (`ALG_MISMATCH`). Esto rechaza `none` y la confusión HS256/RS256-con-clave-pública. `alg: none` y cualquier algoritmo simétrico MUST rechazarse siempre.
5. `typ` distinto de `at+jwt`: `BAD_TYP`.
6. Firma: ES256 con `r ‖ s` de 64 bytes; fallo `INVALID_SIGNATURE`.
7. Claims obligatorios presentes: `MISSING_CLAIM`. `iss` igual al emisor esperado: `BAD_ISSUER`. La audiencia esperada está en `aud`: `BAD_AUDIENCE`. `exp`, `iat`, `nbf` enteros: `BAD_CLAIM_TYPE`.
8. Tiempo, con `leeway` (default 0, máximo recomendado 60 s): `now >= exp + leeway` `EXPIRED`; `now < nbf − leeway` `NOT_YET_VALID`; `iat > now + leeway` `IAT_IN_FUTURE`.

Una implementación MUST validar `aud` siempre y MUST NOT aceptar un token cuyo `iss` no esté configurado.

**Perfiles de firma.** Con un perfil `hybrid` o `pq` (PQ-PROFILES §6.1) los pasos 1 a 6 se reemplazan por la verificación de firmas de PQ-PROFILES §6 (el `typ` `at+jwt` se sigue exigiendo, `BAD_TYP`) y los pasos 7 y 8 se aplican igual sobre el payload. Un verificador `classic` valida un token `hybrid` solo por su ES256.

### 1.2 `acr` y `amr` (RFC 8176, RFC 9470)

El `acr` NUNCA lo elige el cliente: el servidor lo deriva de los métodos (`amr`) realmente cumplidos en la autenticación y lo guarda en la sesión, de modo que también lo llevan los tokens renovados y la sesión SSO reutilizada.

| `acr`                | Significado                                                                   |
| -------------------- | ----------------------------------------------------------------------------- |
| `urn:guardian:acr:1` | Un factor (contraseña o federación)                                           |
| `urn:guardian:acr:2` | Contraseña más un segundo factor (TOTP, OTP por email o SMS)                  |
| `urn:guardian:acr:3` | Contraseña más una clave WebAuthn con verificación de usuario (anti-phishing) |

Los niveles se ordenan por el sufijo numérico: un token con nivel mayor cumple un mínimo menor. Un `acr` desconocido o ausente no cumple ningún mínimo.

`amr`: `pwd`, `otp` (TOTP y OTP por email), `sms`, `hwk` (WebAuthn), `rec` (código de recuperación; valor propio, no registrado en RFC 8176) y `mfa`, que se agrega cuando el segundo factor cuenta. Un código de recuperación NO agrega `mfa` salvo que la política del tenant lo indique (`recoveryCountsAsMfa`).

Step-up (RFC 9470): un endpoint puede exigir un `acr` mínimo y/o un `auth_time` reciente (`max_age`). Si el token no alcanza, responde `401` con `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="...", max_age="..."`. El cliente reautentica con `/oauth2/authorize` (`acr_values`, `max_age`); si la sesión SSO tiene un `acr` menor al pedido, el servidor abre una interacción de step-up en lugar de reutilizarla.

### 1.3 Grant de atestación de app (`urn:guardian:grant-type:app-attestation`)

Token de cliente sin usuario para una app nativa pública que prueba su integridad (Play Integrity o App Attest) sobre un desafío del servidor de un solo uso, ligado al cliente.

- `sub` y `client_id` MUST ser el client_id. El servidor MUST NOT emitir refresh ni ID token.
- `amr` MUST ser `["attest"]`. `att` MUST ser `android` o `ios`. `att_verdict` MUST ser `pass` o `fail`.
- `fail` solo MAY emitirse con el cliente en modo `shadow` (observación). Con `off` el grant MUST rechazarse; en `enforce` sin prueba válida MUST NOT emitirse token.
- TTL de 60 a 900 segundos (600 por defecto).
- Un resource server que confíe en la atestación MUST exigir `att_verdict = "pass"`.
- `att` y `att_verdict` son claims reservados.
- Con una prueba DPoP válida en el canje, el token MUST quedar ligado (`cnf.jkt`) como en cualquier grant.
- El freno por cliente MUST contar solo canjes rechazados y, agotado, MUST NOT rechazar a las IPs sin fallos recientes para ese cliente (un cupo compartido de intentos permitiría negar el servicio a todas las instalaciones).

## 2. Refresh token

- Formato opaco: `"grt1_" b64u(32 bytes aleatorios)` (43 caracteres de cuerpo). Otro prefijo o largo: `BAD_FORMAT`.
- **Almacenamiento:** nunca el token; se guarda `hash = b64u(HMAC-SHA256(SK("refresh", v, []), LP(token)))` junto con la versión `v`.
- **Familias y rotación:** cada refresh consume el token y emite uno nuevo de la misma familia. Estado por token: `usedAt`.
- **Detección de reuso atómica:** el consumo es `UPDATE … SET usedAt = now WHERE hash = ? AND usedAt IS NULL` (`updateMany`). Si afecta 0 filas, el token ya se usó: se revoca la familia entera y se responde error (`REUSE_DETECTED`). Leer y después escribir NO es aceptable (carrera).
- **Orden de rechazo:** token desconocido `INVALID_TOKEN`; familia revocada `FAMILY_REVOKED`; TTL absoluto de la sesión o de inactividad vencidos `EXPIRED` (`now − creada >= absolute_ttl` o `now − último_uso >= idle_ttl`); reuso `REUSE_DETECTED`.
- El refresh viaja solo por cookie o por el cuerpo del endpoint `/oauth2/token`; nunca llega a JavaScript.

## 3. Cookies (patrón BFF)

| Cookie  | Nombre            | Path            | Atributos                                         |
| ------- | ----------------- | --------------- | ------------------------------------------------- |
| Acceso  | `__Host-gdn_at`   | `/`             | `Secure; HttpOnly; SameSite=Strict`, sin `Domain` |
| Refresh | `__Secure-gdn_rt` | `/oauth2/token` | `Secure; HttpOnly; SameSite=Strict`               |
| SSO     | `__Host-gdn_sso`  | `/`             | `Secure; HttpOnly; SameSite=Lax`, sin `Domain`    |

Serialización exacta del `Set-Cookie` (atributos en este orden):

```
<nombre>=<valor>; Path=<path>; Max-Age=<segundos>; Secure; HttpOnly; SameSite=<Strict|Lax>
```

La cookie `__Host-gdn_sso` es la sesión de navegador del servidor de autorización (SSO): permite `prompt=none` y `max_age` en `/oauth2/authorize` sin volver a pedir credenciales. Es propia del servidor, no de las librerías cliente:

- **`SameSite=Lax` fijo** (no configurable a `Strict`): `/oauth2/authorize` se alcanza por una navegación de primer nivel desde el sitio del cliente, y con `Strict` el navegador no enviaría la cookie y `prompt=none` fallaría siempre. `Lax` sigue sin enviarla en subrequests cross-site (formularios `POST`, `fetch`, imágenes).
- **Valor opaco:** 256 bits de CSPRNG en base64url (`[A-Za-z0-9_-]{16,128}`); nunca lleva datos. En la base solo se guarda su HMAC con clave; una fuga de la base no entrega sesiones.
- Mismo formato de `Set-Cookie` que el resto; el borrado usa `Max-Age=0`. La vida es absoluta (`SSO_TTL_SECONDS`) y se revoca al cerrar sesión (RP-initiated logout).
- No se acepta `SameSite=None`. La sesión SSO NO autentica la API de administración ni el token endpoint: solo alimenta la decisión de `/oauth2/authorize`.

- `SameSite=Lax` es configurable; `None` MUST rechazarse (`INVALID_PARAMS`).
- El valor MUST cumplir `[A-Za-z0-9._~-]*` (`INVALID_COOKIE_VALUE`); vacío solo con `Max-Age=0` (borrado).
- `__Host-` exige `Path=/`, `Secure` y ausencia de `Domain`; por eso el refresh, con path acotado, usa `__Secure-`.
- **Path del refresh en un BFF:** el default `/oauth2/token` vale cuando el BFF expone ese endpoint. Un BFF que atiende el refresh en otra ruta (el helper de guardian: `/v1/session`) MAY acotar el path de la cookie de refresh a esa ruta (nunca `/`, nunca la de acceso). Es una opción de la implementación; el default y los vectores `cookie` no cambian.

## 4. CSRF y Origin

- **Doble envío firmado:** `csrf = b64u(rand16) "." b64u(HMAC-SHA256(SK("csrf", v, []), LP(sid) ‖ rand16))`, enviado por el cliente en el header `X-CSRF-Token`. MUST exigirse en todo método no seguro autenticado por cookie.
- **Verificación:** dos partes (`BAD_FORMAT`), `rand` de 16 bytes y MAC de 32. El token no lleva versión, así que se prueba con cada versión `active` o `verify-only` y se compara en tiempo constante. Ninguna coincide (o `sid` distinto): `INVALID_CSRF`. Versiones `retired` no cuentan.
- **Origin / Sec-Fetch-Site:** si hay `Origin`, MUST estar en la allowlist del cliente por comparación exacta (esquema, host y puerto); `null` nunca se acepta (`ORIGIN_DENIED`). Sin `Origin`, solo se permite `Sec-Fetch-Site: same-origin`; si falta o es otro valor: `ORIGIN_MISSING`.

## 5. CORS

- Allowlist explícita por cliente de orígenes `https?://host[:puerto]` sin path ni comodín (`BAD_ORIGIN_CONFIG` si la config no cumple).
- Origen permitido: `Access-Control-Allow-Origin: <ese origen>`, `Access-Control-Allow-Credentials: true`, `Vary: Origin`. Origen ausente o no permitido: sin `Access-Control-Allow-*`, solo `Vary: Origin`.
- Jamás se refleja un origen arbitrario cuando se envían credenciales, ni se usa `*`.

## 6. Consideraciones de seguridad

- **Confusión de algoritmos:** el `alg` lo decide la clave registrada; ES256/EdDSA no comparten material con HS*.
- **Confusión de tipos:** `typ: at+jwt` evita aceptar un ID token como access token; `aud` y `iss` obligatorios evitan el uso entre servicios.
- **Rotación de claves de firma:** automática y en dos tiempos. Ciclo de vida de una clave: `pending` -> `active` -> `retired`.
  - **Pre-publicación:** la clave siguiente se genera y se publica en la JWKS como `pending` al menos `JWKS_CACHE_SECONDS x 2` antes de activarse, para que los verificadores con la JWKS en caché ya la conozcan cuando empiece a firmar. Ese margen se respeta aun si la clave ya estaba vencida (por ejemplo, tras un cambio de algoritmo).
  - **Nunca se firma con una clave `pending` ni con una `retired`.** Solo la `active` firma.
  - **Activación:** cumplido el margen y llegada la hora, la `pending` pasa a `active` y la anterior a `retired` en una sola transacción; a lo sumo una `active` y una `pending` a la vez.
  - Una clave retirada sigue en la JWKS hasta que expire su último token (`retiredAt` + TTL máximo + skew).
  - La primera clave del sistema entra directamente como `active`: aún no hay verificadores con caché.
- **Refresh:** el reuso es señal de robo; revocar la familia limita el daño. El hash con clave evita que una filtración de la base entregue tokens válidos.
- **Cookies:** los prefijos `__Host-`/`__Secure-` impiden que un subdominio o un canal inseguro las fije; `HttpOnly` aleja los tokens de XSS. Sin tokens en `localStorage`.
- **CSRF:** el token ligado a `sid` impide su reutilización entre sesiones; la comprobación de `Origin` es defensa en profundidad.
- **CORS:** una allowlist reflejada solo para orígenes registrados evita exfiltración con credenciales.
- **Logs:** nunca se registran tokens, hashes de refresh ni valores CSRF; `jti` y `sid` sí.

## 7. Decisiones sobre ambigüedades

- El plan nombra `__Host-gdn_rt` y luego dice que el refresh usa `__Secure-` con `Path=/oauth2/token`; se resuelve a favor de `__Secure-gdn_rt` (un `__Host-` no admite `Path` distinto de `/`).
- `typ: at+jwt` es obligatorio (RFC 9068); el plan no lo menciona.
- Claims obligatorios: se exigen los que siempre están presentes (también en M2M); `sid`, `scope`, `amr`, `acr` y `auth_time` son opcionales porque `client_credentials` no tiene sesión de usuario.
- El token CSRF no incluye versión: se verifica contra todas las versiones válidas de `csrf`.
- Sin `Origin` se acepta solo `Sec-Fetch-Site: same-origin`; las navegaciones (`none`) no son escrituras cross-site y no aplican a métodos no seguros con cookie.
- `HMAC(SK("refresh"), token)` usa `LP(token)` como mensaje y `SK("refresh", v, [])` sin segmentos.
- `aud` con varias audiencias en token-exchange (RFC 8693 §2.1, `audience`/`resource` repetidos): todas MUST estar registradas en el cliente (si una no, se rechaza todo con `invalid_target`); el `scope` es único para todas, y si `aud` nombra más de un recurso registrado el token MUST NOT llevar `permissions`. Ningún otro grant ni parámetro admite repetidos (RFC 6749 §3.1).

## 8. Vectores

`tokens.json`: `refresh-hash`, `refresh-sequence` (rotación, reuso que revoca la familia, TTL de inactividad y absoluto), `csrf-issue`, `csrf-verify`, `csrf-origin`, `cookie`, `cors` y `jwt-verify` (ES256 y EdDSA válidos; expirado, nbf, iat, issuer, audiencia, claim faltante, `alg: none`, confusión HS256, `alg` distinto del de la clave, `kid` desconocido, `typ`, `crit`, payload o firma alterados). Los tokens JWT de los vectores se firmaron con ES256 determinista (RFC 6979); un verificador no firma, solo valida lo dado.
