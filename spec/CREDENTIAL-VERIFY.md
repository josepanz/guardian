# CREDENTIAL-VERIFY — Verificación remota de credenciales de API Clients

Versión del formato: `1`. Vectores: `spec/vectors/credential-verify.json`. Depende de GAK-1 (API key), GRS-1 (firma de requests) y TOKENS (introspección y feed de revocaciones).

MUST, SHOULD y MAY según RFC 2119 / RFC 8174.

## 1. Alcance

Un resource server (RS) recibe la credencial de un API Client (API key GAK-1, `Authorization: Basic` con secreto `gcs1_` o una request firmada con GRS-1) y delega su verificación en el auth-server con `POST /v1/credentials/verify`. Es el modo por defecto de los adapters: el RS no necesita la master key ni el subárbol GKD-1, ni conoce los secretos. Es análogo a la introspección (RFC 7662): una respuesta `active` con el principal, y `active: false` para todo lo demás.

Los modos locales (`KeyDeriver` con subárbol GKD-1 delegado, directorio de secretos, registro de claves GRS-1) siguen siendo una opción de baja latencia y no se tocan aquí.

Este documento fija: el contrato HTTP (§2 a §5), la caché y su invalidación (§6), la seguridad (§7), el consumo del feed de revocaciones (§8) y la verificación de `cnf` en los adapters (§9). Node y Java MUST implementarlo igual.

## 2. Autenticación del RS

El endpoint NO es público. El RS se autentica como API Client en cualquiera de sus modos (Bearer `client_credentials`, `basic`, `api_key` o GRS-1) y su cliente MUST tener el scope `credentials:verify`.

- Con Bearer, el token MUST llevar la audiencia del API de clientes del auth-server (`aud`); un token con otra audiencia es un 401.
- Sin credencial o credencial del RS inválida: `401`. Sin el scope: `403`. Rate limit del propio RS: `429` con `Retry-After`. Estos tres son del RS, nunca de la credencial verificada.
- El RS MUST llamar sobre TLS fuera de localhost (§7).

## 3. Pedido

```
POST /v1/credentials/verify
Content-Type: application/json
Authorization: <credencial del RS>

{ "type": "api_key" | "basic" | "grs1", ... }
```

Campos por tipo. Ningún otro campo es válido (`UNKNOWN_FIELD`); un campo de otro tipo tampoco.

| `type`    | Campos obligatorios                       | Significado                                                                                  |
| --------- | ----------------------------------------- | -------------------------------------------------------------------------------------------- |
| `api_key` | `credential`                              | La API key GAK-1 completa, tal como la presentó el cliente (`x-api-key`)                     |
| `basic`   | `credential`                              | El valor tras `Basic ` en `Authorization` (base64 de `client_id:secret`), sin decodificar    |
| `grs1`    | `kid`, `scheme`, `canonical`, `signature` | Los insumos de GRS-1: el cuerpo de la request NUNCA viaja, solo su hash dentro del canonical |

Campo opcional en los tres: `client_ip`, la IP real del cliente final según los proxies de confianza del RS (literal IPv4 o IPv6, hasta 45 caracteres). El auth-server la usa para la allowlist `allowedIps` del cliente; si el cliente tiene allowlist y falta `client_ip`, la verificación MUST fallar cerrada (`active: false`).

### 3.1 Validación del pedido

El cuerpo MUST ser un objeto JSON de a lo sumo 16 KiB. Orden de chequeo, deteniéndose en el primero que falle; todos responden `400` con un cuerpo de error genérico (sin eco de la credencial):

1. `type` ausente o fuera de la lista: `BAD_TYPE`.
2. Campo de otro tipo o desconocido: `UNKNOWN_FIELD`.
3. Falta un campo obligatorio, o no es una cadena: `MISSING_FIELD`.
4. `credential` (api_key, basic): de 1 a 4096 caracteres, sin caracteres de control (< 0x20 o 0x7F): `BAD_CREDENTIAL`.
5. `kid` (grs1): `[A-Za-z0-9._~-]{1,64}`: `BAD_KID`.
6. `scheme` (grs1): uno de `GRS1-HMAC-SHA256`, `GRS1-ES256`, `GRS1-ED25519`, `GRS1-MLDSA65`: `BAD_SCHEME`.
7. `signature` (grs1): `b64u` estricto (`[A-Za-z0-9_-]`, sin relleno) de 1 a 4500 caracteres: `BAD_SIGNATURE`.
8. `canonical` (grs1): de 1 a 8192 caracteres y con la forma de §3.2: `BAD_CANONICAL`.
9. `client_ip` (si está): IPv4 o IPv6 literal válido: `BAD_CLIENT_IP`.

Los códigos son internos (logs, auditoría, vectores); el RS solo ve el `400`.

### 3.2 El canonical de GRS-1

`canonical` es exactamente el request canónico de GRS-1 §2, que el RS construye con el core a partir de la request que recibió (método, ruta, query, headers firmados y hash SHA-256 del cuerpo). El auth-server NO lo reconstruye: la firma garantiza su integridad, y el RS es el que responde por que describa la request real. Para operar sobre él, el auth-server lo parte por `LF` y exige, de adelante hacia atrás:

- al menos 8 componentes;
- el primero es `GRS1`;
- el segundo es el método, `[A-Z]+`;
- el tercero (ruta) empieza con `/`;
- el cuarto es la query canónica (puede ser vacía);
- los siguientes, hasta los tres últimos, son los headers firmados (`nombre:valor`, nombre `[a-z0-9-]+`), al menos uno, y uno de ellos MUST ser `host`;
- los tres últimos son `ts` (`0|[1-9][0-9]{0,11}`), `nonce` (`b64u` de 16 bytes) y el hash del cuerpo (64 hex en minúscula).

Como ningún componente puede contener `LF` (GRS-1 §2), esta descomposición es única. `ts` y `nonce` salen del canonical.

## 4. Verificación en el servidor

Todo rechazo de credencial es el mismo resultado (§5.2). El motivo real, con un código estable y sin la credencial, va solo a la auditoría.

- **`api_key`:** validación en capas de GAK-1 §4 (formato, CRC, prefijo, env, kid, estado, expiración, versión de master key, recálculo del secreto con generación actual o `g − 1` en gracia). Después, la política común del cliente (§4.1).
- **`basic`:** se decodifica el base64 en `client_id` y `secret` (el primer `:` separa), y se compara `HMAC-SHA256(SK("apikey-lookup", v, []), secret)` con los hashes vigentes del cliente en tiempo constante (el actual y, en gracia, el anterior). Si el `client_id` no existe se calcula igual el HMAC contra un señuelo, con las mismas consultas y el mismo tiempo (anti-enumeración). Después, la política común.
- **`grs1`:** en este orden, deteniéndose en el primer fallo (GRS-1 §5):
  1. `kid` registrado (si no, rechazo, con verificación señuelo de igual costo);
  2. `scheme` igual al algoritmo registrado para el `kid`;
  3. skew: `|now − ts| <= skew` (default 300 s, configurable en el servidor);
  4. firma sobre `canonical` (UTF-8) en tiempo constante;
  5. política común (§4.1);
  6. **recién ahora** se consume el nonce (`SET NX` con clave `kid:nonce`, TTL `2 × skew`); repetido: rechazo; sin store de nonces: `503` (fallo cerrado, nunca se acepta sin store).

  Una firma inválida MUST NOT consumir el nonce.

### 4.1 Política común

Es la MISMA cadena que autentica a un API Client en cualquier otra ruta; una implementación NO la duplica:

1. estado del cliente `active`, sin borrado lógico, sin `expiresAt` vencido, tenant activo;
2. el modo de la credencial (`api_key`, `basic` o `signed`) está en `allowedAuthModes` efectivos (el cliente más su perfil);
3. `client_ip` dentro de `allowedIps`, y presente si el perfil exige IP;
4. rate limit del cliente verificado (`rateLimitPerMinute` y `burst`).

Además, **el cliente verificado MUST pertenecer al mismo tenant que el RS**; si no, el resultado es el rechazo genérico (aislamiento entre tenants, anti-BOLA).

El incumplimiento de 1 a 3 es el rechazo genérico (§5.2). Para 4, y solo con la credencial ya comprobada como válida, la respuesta es `429` con `Retry-After` (no filtra nada que el titular de la credencial no conozca).

## 5. Respuesta

Siempre con `Cache-Control: no-store`.

### 5.1 Credencial válida: `200`

```json
{
  "active": true,
  "type": "api_key",
  "client_id": "svc-reports",
  "sub": "svc-reports",
  "tenant": "acme",
  "scopes": ["reports:read"],
  "status": "active",
  "kid": "AbC123...",
  "profile": "integrator",
  "exp": 1700003600,
  "cache_ttl": 60
}
```

- `active`: `true`.
- `type`: el del pedido.
- `client_id`: el identificador público del API Client; `sub` es igual (el principal de un cliente es el propio cliente).
- `tenant`: el identificador público del tenant.
- `scopes`: scopes efectivos del cliente (`dominio:acción`), tal cual los usa `RequireScopes`.
- `status`: siempre `active` (cualquier otro estado es `active: false`).
- `kid`: solo `api_key` y `grs1`.
- `profile`: nombre del perfil heredado, si lo hay.
- `exp`: segundos Unix del momento en que la credencial presentada deja de valer (el mínimo entre el vencimiento del cliente, el de la credencial y el fin de la gracia si se presentó la generación anterior); `null` si no vence.
- `cache_ttl`: segundos que el RS puede reutilizar este resultado (§6). Entero de 0 a 60.

### 5.2 Rechazo: `200` con `active: false`

```json
{ "active": false }
```

Es la respuesta para credencial inexistente, mal formada en su contenido (cuando el pedido en sí es válido), secreto equivocado, revocada, suspendida, vencida, modo no permitido, IP fuera de la allowlist, firma inválida, nonce repetido, `ts` fuera de skew y cliente de otro tenant. NO hay ningún otro campo, y el tiempo de respuesta MUST ser el mismo para un cliente inexistente que para un secreto equivocado (anti-enumeración). El RS lo traduce a su `401` genérico.

### 5.3 Errores

| Estado | Cuándo                                                                          | Cuerpo                                   |
| ------ | ------------------------------------------------------------------------------- | ---------------------------------------- |
| `400`  | Pedido inválido (§3.1)                                                          | error genérico, sin eco de la credencial |
| `401`  | Credencial del RS ausente o inválida                                            | genérico                                 |
| `403`  | El RS no tiene el scope `credentials:verify`                                    | genérico                                 |
| `429`  | Rate limit del RS, del cliente verificado (§4.1) o presupuesto de rechazos (§7) | `Retry-After` en segundos                |
| `503`  | Sin store de nonces (`grs1`) o dependencia crítica caída                        | genérico                                 |

Fallo cerrado en el RS: ante `5xx`, timeout, red caída, respuesta que no es JSON o un `active` que no es exactamente `true`, la credencial se rechaza (el RS responde `401` o `503`, nunca acepta). Ante `429` del auth-server, `503` al cliente.

## 6. Caché del RS

- **`api_key` y `basic`:** el RS MAY cachear el resultado positivo durante `min(cache_ttl, 60)` segundos. La clave de caché es `b64u(SHA-256("cv1" ‖ LP(type) ‖ LP(material)))` con `material` = el `credential` presentado (la credencial nunca se usa como clave en claro ni se guarda). `cache_ttl` es `min(ttl_configurado, 60, exp − now)` y nunca negativo; un `exp` ya pasado da `0`.
- **`grs1`:** NUNCA se cachea (`cache_ttl` es `0`): cada request lleva un nonce de un solo uso, y cachear saltearía el anti-replay.
- **Sin stale-if-error:** una entrada vencida se descarta; con el auth-server caído no se sirve de caché fuera de su TTL.
- **Resultado negativo:** no se cachea.
- **Invalidación:** cada entrada se etiqueta con `client_id` y `kid`. Un evento del feed de revocaciones (§8) con ese `client_id` o `kid` descarta las entradas etiquetadas de inmediato. Si el feed falla, el TTL corto (≤ 60 s) es el límite duro.
- El RS SHOULD acotar la caché (LRU) y no cachear más de 64 entradas por `client_id`.

## 7. Seguridad

- **TLS obligatorio** fuera de localhost: una implementación del RS MUST rechazar una URL `http:` salvo un modo explícito de pruebas locales. La credencial viaja en claro dentro del TLS.
- **No loguear la credencial** ni el `canonical`/`signature` completos, ni en el RS ni en el auth-server, ni en errores ni en trazas. Se registra `client_id`, `kid`, el tipo y un código estable.
- **Sin redirecciones** en la llamada del RS, con timeout explícito y tope de tamaño de la respuesta (256 KiB). `5xx`, timeout o respuesta no verificable: rechazo.
- **Rate limit en capas:** el del RS (como cualquier API Client), el del cliente verificado, y un presupuesto de rechazos por RS por minuto (la mitad de su `rateLimitPerMinute`, mínimo 1, más `burst`): superado, los rechazos devuelven `429` en lugar de `active: false`. El contador MUST ser compartido entre réplicas (Redis); sin Redis, en memoria por pod con warning.
- **Anti-enumeración:** §5.2. Los códigos internos distintos nunca salen por la red.
- **Auditoría:** cada verificación rechazada deja un registro (`client.auth` con el modo y el motivo estable, sin la credencial) en la cadena de auditoría append-only. Las válidas se resumen con `lastUsedAt` del cliente (a lo sumo una vez por minuto).
- **Tiempo constante** en CRC, secreto, HMAC y firma. **Aislamiento por tenant:** §4.1.
- **El RS es un punto de confianza:** quien tiene `credentials:verify` puede probar credenciales de su tenant; el scope se concede solo a resource servers propios, con IP allowlist si el perfil lo permite.

## 8. Feed de revocaciones en el RS

El RS mantiene su caché (§6) al día con el feed de GAK-1 §5, autenticándose como API Client con el scope `credentials:read` (el mismo cliente del RS puede tener los dos scopes).

- **Push por SSE:** `GET /v1/credentials/revocations/stream`, `Accept: text/event-stream`. Cada evento: `id: <seq>`, `event: revocation` y `data` con el JSON `{seq, type, tenantId, clientId, kid, reason, at}` (`kid` puede ser `null`). `event: reconnect` pide reconectar (el servidor renueva el stream cada 15 minutos). Una línea que empieza con `:` es un latido y se ignora.
- **Reanudación:** al reconectar, el RS envía `Last-Event-ID` con el último `seq` aplicado; el servidor reenvía lo perdido sin duplicar. Un `seq` menor o igual al último aplicado se descarta.
- **Reconexión con backoff:** ante cualquier corte o error, esperar `min(30 s, 1 s × 2^n)` con jitter de ±20 % (el contador `n` vuelve a 0 con la primera conexión exitosa), sin reintentos inmediatos en bucle. Un `401` o `403` es una falla de configuración del RS: se sigue reintentando con el mismo backoff y se informa por el callback de errores.
- **Polling de respaldo:** `GET /v1/credentials/revocations?since=<seq>` (páginas de hasta 500 eventos, `nextSince`). Mientras el stream no esté conectado, el RS MUST sondear (default cada 5 s); con el stream conectado, el sondeo se suspende. Al (re)conectar el stream se hace una pasada de polling para cubrir el hueco.
- **Efecto de cada evento:** descartar de la caché todo lo etiquetado con su `clientId` o su `kid`. Un evento no se interpreta más allá de eso: el estado real lo decide el auth-server en la próxima verificación.
- **Fallo cerrado:** el feed caído no extiende nunca el TTL de la caché (§6).

## 9. Ligadura `cnf` de tokens en los adapters

Un access token con el claim `cnf` está ligado a una clave del titular. Los adapters MUST verificar la prueba de posesión; antes rechazaban todo token con `cnf`. Un `cnf` presente que el adapter no sabe verificar sigue siendo un rechazo (fallo cerrado).

- **DPoP (RFC 9449), `cnf.jkt`:** el cliente envía `DPoP: <prueba>` y `Authorization: DPoP <token>` (también se acepta `Bearer`). El adapter MUST verificar, con las primitivas del core:
  1. la prueba: `typ` `dpop+jwt`, `alg` ES256 o EdDSA, la `jwk` pública del propio header sin miembros privados, firma válida;
  2. `htm` igual al método y `htu` igual a la URL absoluta de la request sin query ni fragmento (la URL pública, no la interna detrás del proxy);
  3. `iat` dentro de una ventana de ±60 s;
  4. `ath` igual a `b64u(SHA-256(<access token>))`;
  5. el thumbprint de la `jwk` (RFC 7638) es igual a `cnf.jkt` del token (tiempo constante);
  6. `jti` de un solo uso: el adapter registra `jti` en un store de nonces con TTL igual a la ventana; repetido: rechazo; sin store disponible: `503`.
     Más de una cabecera `DPoP`, o prueba ausente cuando el token trae `cnf.jkt`: rechazo.
- **mTLS (RFC 8705), `cnf.x5t#S256`:** el adapter recibe, por una función provista por la aplicación, el thumbprint `b64u(SHA-256(DER del certificado cliente))` de la conexión (de TLS terminado en la propia aplicación o de un proxy de confianza que lo informa por un header que la aplicación valida). MUST ser igual a `cnf["x5t#S256"]` en tiempo constante. Sin proveedor de thumbprint configurado, o sin certificado: rechazo. El adapter NO confía en un header de certificado por sí mismo.
- Un `cnf` con ambos miembros exige las dos verificaciones; un `cnf` con otros miembros desconocidos y ninguno de los dos anteriores es un rechazo.

## 10. API de referencia

| Operación                                 | Node (`@josepanz/guardian-core`)                                         | Java (`guardian-core`)                                                                  |
| ----------------------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| Verificar insumos GRS-1 (§4, pasos 1 a 4) | `verifyCanonicalSignature`                                               | `Grs1Verifier.verifyCanonical`                                                          |
| Partir el canonical (§3.2)                | `parseGrsCanonical`                                                      | `Grs1.parseCanonical`                                                                   |
| Validar el pedido (§3.1)                  | `checkVerifyRequest`                                                     | `CredentialVerify.checkRequest`                                                         |
| TTL de caché (§6)                         | `verifyCacheTtl`                                                         | `CredentialVerify.cacheTtl`                                                             |
| Clave de caché (§6)                       | `verifyCacheKey`                                                         | `CredentialVerify.cacheKey`                                                             |
| Credenciales remotas (modo por defecto)   | `remoteApiKeyCredential`, `remoteBasicCredential`, `remoteGrsCredential` | `RemoteCredentialClient`, `RemoteCredentialVerifier.apiKey`, `.basic`, `.grs1`          |
| Feed SSE con respaldo de polling          | `RevocationFeed` (`start`, `stop`)                                       | `RevocationFeed` (`start`, `stop`, `close`)                                             |
| Verificación de `cnf`                     | `verifyConfirmation`                                                     | `Confirmation.assertConfirmation` (DPoP: `Dpop.verify`; mTLS: `MtlsThumbprintProvider`) |

## 11. Decisiones sobre ambigüedades

- **`active: false` y no `401`** para credenciales verificadas y rechazadas: distingue "el auth-server no entendió o no autorizó al RS" (4xx) de "la credencial es mala" (resultado), igual que RFC 7662, y mantiene un único camino de tiempo.
- **`basic` viaja sin decodificar:** el RS no necesita tocar el secreto; el auth-server aplica la misma decodificación que en su propia autenticación de clientes.
- **GRS-1 no se cachea:** el nonce de un solo uso lo impide por diseño.
- **El canonical lo arma el RS:** el cuerpo no viaja (puede ser grande o sensible). El RS ya es de confianza para describir la request; la firma impide que un tercero lo altere.
- **Mismo tenant:** un RS no verifica credenciales de otro tenant, igual que el feed y `credentials/status`.
- **Rechazos con presupuesto:** frena el uso del endpoint como oráculo masivo sin tumbar las verificaciones válidas del RS.

## 12. Vectores

`credential-verify.json`: `cv-request-check` (los tres tipos válidos y un rechazo por cada código de §3.1, incluidos campos extra y canonical mal formado), `cv-canonical-parse` (descomposición de §3.2, con uno y varios headers, query vacía y rechazos), `cv-grs-verify` (HMAC, ES256 y Ed25519 válidos; borde de skew; firma, canonical, kid y esquema alterados; el orden de los chequeos), `cv-cache-ttl` (tope de 60 s, `exp` cercano, `exp` pasado, tipo `grs1` y configuración menor) y `cv-cache-key` (clave por tipo y material).
