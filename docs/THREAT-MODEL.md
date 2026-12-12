# THREAT-MODEL — STRIDE por componente

Modelo de amenazas de guardian. Para cada componente: qué protege, quién lo ataca y, por categoría STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege), la amenaza, el control que existe y dónde se prueba. Complementa a `docs/SECURITY-MODEL.md` (decisiones y tabla de correcciones) y `docs/ASVS-MAPPING.md` (requisito → archivo → test).

## Activos y fronteras de confianza

| Activo                                                    | Por qué importa                                            |
| --------------------------------------------------------- | ---------------------------------------------------------- |
| Master key (ROOT)                                         | Todo se deriva de ella; sin custodia la base es inservible |
| Claves de firma de tokens                                 | Quien las tiene emite identidades                          |
| Credenciales de clients (`gcs1_`, GAK-1, claves públicas) | Acceso máquina a máquina                                   |
| Sesiones, refresh tokens y cookies BFF                    | Acceso de personas                                         |
| Factores MFA y códigos de recuperación                    | Segundo factor                                             |
| Cadena de auditoría                                       | Evidencia                                                  |
| Datos de usuarios (correo, teléfono)                      | PII                                                        |

Fronteras: Internet → ingress/nginx → UIs estáticas y auth-server; auth-server → PostgreSQL, Redis, proveedores de notificación y IdP/LDAP/verificadores externos (salida con allowlist); operador → consola y CLI de ceremonia (fuera de línea).

Supuestos: TLS terminado por un ingress confiable; los CIDR de proxies de confianza están bien configurados; el operador custodia la master key por shares; el navegador del usuario no está comprometido (un XSS sí se considera, de ahí las cookies HttpOnly y la CSP).

## auth-server (NestJS)

| STRIDE | Amenaza                                                                        | Control                                                                                                           | Evidencia                                                                                 |
| ------ | ------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| S      | Suplantar a un usuario adivinando contraseñas o códigos                        | Argon2id, lockout progresivo por cuenta e IP, captcha, rate limit estricto, intentos acotados por interacción MFA | `AS/test/e2e/mfa.e2e-spec.ts`, `AS/src/modules/identity/internal-identity.source.spec.ts` |
| S      | Suplantar a un client o integrador                                             | `client_secret`, `private_key_jwt`, GAK-1 y GRS-1 con anti-replay, DPoP opcional                                  | `AS/test/e2e/api-client-modes.e2e-spec.ts`, `CORE/test/grs.vectors.test.ts`               |
| S      | Enumerar cuentas                                                               | Respuestas idénticas, hash señuelo, mismo tiempo                                                                  | `AS/test/e2e/account.e2e-spec.ts`                                                         |
| T      | Alterar un token                                                               | Firma ES256/RS256/EdDSA, `alg` fijado, validación de claims                                                       | `AS/test/e2e/oauth-token.e2e-spec.ts`                                                     |
| T      | Reuso o carrera del refresh token o del código                                 | `updateMany` condicional atómico, familia revocada                                                                | `AS/test/e2e/oauth-token.e2e-spec.ts`                                                     |
| T      | Cambiar un `redirect_uri` o inyectar un `state`                                | Coincidencia exacta, PKCE S256 obligatorio                                                                        | `AS/test/e2e/oauth-authorize.e2e-spec.ts`                                                 |
| R      | Negar una acción administrativa                                                | Auditoría append-only con hash encadenado y verificación                                                          | `AS/test/e2e/admin-platform.e2e-spec.ts`                                                  |
| I      | Filtrar secretos o PII en logs o errores                                       | Logger sin PII, errores genéricos con `traceId`, secretos mostrados una vez                                       | `AS/src/common/logging/json-logger.spec.ts`                                               |
| I      | Leer la base y obtener material útil                                           | Solo hashes con clave y blobs GEE-1/GKB-1 con AAD; la master key está fuera de la base                            | `CORE/test/gee.vectors.test.ts`                                                           |
| D      | Agotar CPU con Argon2id o inundar endpoints                                    | Rate limit global y estricto, Redis compartido, HPA por CPU                                                       | `AS/test/e2e/errors-and-headers.e2e-spec.ts`                                              |
| D      | SSRF o colgarse por un IdP lento                                               | Allowlist de salida, timeout, tope de bytes, circuit breaker                                                      | `AS/test/e2e/identity-sources.e2e-spec.ts`                                                |
| E      | Usar una ruta sin permiso (BFLA) o ajena (BOLA)                                | Guard global con deny por defecto; 404 para lo ajeno                                                              | `AS/test/e2e/route-permissions.e2e-spec.ts`                                               |
| E      | Escalar privilegios asignándose un rol                                         | Anti-escalada y maker-checker para roles privilegiados                                                            | `AS/test/e2e/admin-maker-checker.e2e-spec.ts`                                             |
| E      | Usar un token de otra audiencia (p. ej. de autoservicio contra administración) | Audiencias separadas por API                                                                                      | `AS/test/e2e/route-permissions.e2e-spec.ts`                                               |

**Autoservicio `/v1/me`:** un usuario solo actúa sobre sí mismo (no hay `:userId` en las rutas, los ids de factor y sesión se buscan siempre con el `userId` del token). Las operaciones sensibles exigen autenticación reciente y MFA si ya hay factores. Riesgo residual: un atacante con la sesión viva y el segundo factor puede cambiar la contraseña; se mitiga con aviso por correo y revocación del resto de las sesiones.

**Login federado:** el `amr` de un IdP externo no se copia a la sesión salvo con `trust_idp_amr` explícito y valores de una lista cerrada; el default es exigir el MFA local (`AS/src/modules/mfa/federated-mfa.ts`).

## BFF (`/v1/bff/*`, cookies de sesión y CSRF)

| STRIDE | Amenaza                                                                  | Control                                                                                                      | Evidencia                                   |
| ------ | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------- |
| S      | Login CSRF (el atacante inyecta su código en el navegador de la víctima) | `state` ligado a una cookie HttpOnly `__Host-gdn_bff` y comparado en tiempo constante                        | `AS/test/e2e/bff-session.e2e-spec.ts`       |
| T      | Cambiar el destino posterior al login (open redirect)                    | `return_to` solo path relativo validado; `redirect_uri` solo el registrado del cliente                       | `AS/test/e2e/bff-session.e2e-spec.ts`       |
| T      | CSRF contra la API con cookie                                            | Double-submit firmado ligado a `sid` + `Origin`/`Sec-Fetch-Site`                                             | `AS/test/e2e/bff-session.e2e-spec.ts`       |
| I      | Robo de tokens por XSS                                                   | Tokens solo en cookies HttpOnly; el SPA no ve código, verificador ni tokens                                  | `E2E/account.spec.ts`, `E2E/admin.spec.ts`  |
| I      | Robo del verificador PKCE                                                | Cookie HttpOnly, `Secure`, vida de 10 minutos, un solo uso                                                   | `AS/test/e2e/bff-session.e2e-spec.ts`       |
| D      | Inundar `/v1/bff/login`                                                  | `@Throttle(STRICT)`                                                                                          | `AS/test/e2e/route-permissions.e2e-spec.ts` |
| E      | Usar el BFF con un cliente que no es de la consola                       | Solo clientes públicos, `cookieSession`, `authorization_code` y callback registrado en el host de la request | `AS/test/e2e/bff-session.e2e-spec.ts`       |

Riesgo residual: el host de la request decide qué `redirect_uri` registrado se usa; detrás de un proxy hay que fijar `Host` (nginx usa `$http_host`) y los CIDR de proxies de confianza.

## login-ui

| STRIDE | Amenaza                                       | Control                                                                                                             | Evidencia                      |
| ------ | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| S      | Pantalla de login falsa o framing             | `frame-ancestors 'none'`; CSP estricta                                                                              | `LU/src/csp.test.ts`           |
| T      | Inyección de HTML o scripts                   | React sin `innerHTML`, CSP sin `unsafe-inline`, branding por CSSOM                                                  | `LU/src/static-guards.test.ts` |
| I      | Tokens o códigos en JS, referrers o historial | Sin almacenamiento; la UI no ve el código (el final es una navegación del servidor); `Referrer-Policy: no-referrer` | `LU/src/static-guards.test.ts` |
| I      | Ver factores de otra persona en "Mi cuenta"   | Sesión BFF y autoservicio por token; la UI no recibe secretos TOTP más que al enrolar                               | `AS/test/e2e/me.e2e-spec.ts`   |
| D      | Fuerza bruta de TOTP                          | Intentos acotados por interacción y rate limit                                                                      | `AS/test/e2e/mfa.e2e-spec.ts`  |
| E      | Saltar el segundo factor                      | El servidor decide el siguiente paso; la UI solo lo sigue                                                           | `LU/src/mfa.test.tsx`          |

## admin-console

| STRIDE | Amenaza                                               | Control                                                                                 | Evidencia                                                          |
| ------ | ----------------------------------------------------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| S      | Sesión robada                                         | Cookies HttpOnly/`Secure`/`SameSite`, renovación con refresh rotado y revocable         | `E2E/admin.spec.ts`                                                |
| T      | Cambios cross-site                                    | CSRF firmado y `Origin` de la consola en la lista del servidor (`ADMIN_CONSOLE_URL`)    | `AS/test/e2e/bff-session.e2e-spec.ts`                              |
| R      | Negar un cambio                                       | Todo cambio queda en la auditoría del tenant; la consola puede verificar la cadena      | `AC/src/platform.test.tsx`                                         |
| I      | Secreto expuesto después de emitido                   | `SecretOnce`: en memoria del componente, se descarta y no hay forma de volver a pedirlo | `AC/src/clients.test.tsx`, `E2E/admin.spec.ts`                     |
| I      | Material de master key en la consola                  | Solo versión, estado y KCV                                                              | `AS/test/e2e/admin-platform.e2e-spec.ts`                           |
| E      | Mostrar o usar funciones sin permiso                  | Menú por permisos (solo guía) y 403/404 del servidor                                    | `AC/src/app.test.tsx`, `AS/test/e2e/route-permissions.e2e-spec.ts` |
| E      | Cambios de política MFA o de fuentes sin reautenticar | `@StepUp` (acr MFA y `max_age`) en tenants y fuentes; aviso global de reautenticación   | `AS/test/e2e/admin-platform.e2e-spec.ts`, `AC/src/app.test.tsx`    |

## Adapters (Node: NestJS, Express, client; Java: servlet y starters)

| STRIDE | Amenaza                                   | Control                                                                 | Evidencia                                          |
| ------ | ----------------------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------- |
| S      | Aceptar tokens de otro emisor o audiencia | Verificación estricta con JWKS, `iss`, `aud`, algoritmos fijos          | `CORE/test/jwt-jose.test.ts`                       |
| T      | Replay de requests firmadas               | GRS-1: firma primero, nonce después (`SET NX`), 503 sin store           | `CORE/test/grs.test.ts`                            |
| I      | Aceptar una key revocada por la caché     | Caché positiva ≤ 60 s sin stale-if-error, feed SSE más polling          | `AS/test/integration/sse-two-replicas.int-spec.ts` |
| D      | Cascada por caída del auth-server         | Caché acotada, fallo cerrado; el cliente saliente reintenta con backoff | `CORE/test/remote-credential.test.ts`              |
| E      | Un guard que deja pasar sin configuración | Fallo cerrado por defecto; `open` y `shadow` explícitos y con warning   | `node/packages/nestjs/src/*.test.ts`               |

## core (criptografía)

| STRIDE | Amenaza                          | Control                                                                        | Evidencia                                                    |
| ------ | -------------------------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------ |
| T      | Mover un ciphertext a otra fila  | GEE-1 con AAD (`contexto` y `recordId`)                                        | `CORE/test/gee.vectors.test.ts`                              |
| T      | Mezclar propósitos de clave      | GKD-1: propósitos cerrados, salt de dominio, la ROOT nunca se usa directo      | `CORE/test/gkd.vectors.test.ts`                              |
| I      | Fuga por tiempo o por `toString` | Comparaciones en tiempo constante, buffers borrados, sin material en `toJSON`  | `CORE/test/properties.test.ts`, `CORE/test/keyblock.test.ts` |
| I      | Custodio con la ROOT completa    | Shamir k-de-n o componentes XOR con KCV; la CLI no escribe a disco sin `--out` | `CORE/test/sss.vectors.test.ts`, `CORE/test/cli.test.ts`     |
| E      | Divergencia Node/Java            | Vectores compartidos y generador de referencia independiente                   | `.github/workflows/ci-spec.yml`                              |
| I      | Ataque cuántico a lo asimétrico  | Perfiles `hybrid` y `pq`; simétrico sin cambios                                | `CORE/test/pq.vectors.test.ts`                               |

## captcha

| STRIDE | Amenaza                                 | Control                                                  | Evidencia                                 |
| ------ | --------------------------------------- | -------------------------------------------------------- | ----------------------------------------- |
| S      | Reusar un token resuelto                | GCT-1 de un solo uso (`cid` único)                       | `AS/test/e2e/captcha.e2e-spec.ts`         |
| T      | Cambiar la IP o el sitio del token      | Token ligado a sitio, host e IP con HMAC diario          | `CORE/test/gct.vectors.test.ts`           |
| I      | Embeber el widget en un sitio ajeno     | `frame-ancestors` por sitio, nunca `*`; hosts permitidos | `E2E/captcha-widget.spec.ts`              |
| D      | Fallo abierto sin secreto               | Fallo cerrado; el gateway cae al motor local             | `AS/test/e2e/captcha-gateway.e2e-spec.ts` |
| E      | Confiar en `X-Forwarded-For` arbitrario | Solo con proxies de confianza (CIDR)                     | `AS/src/common/net/cidr.spec.ts`          |

## notificaciones

| STRIDE | Amenaza                                             | Control                                                                            | Evidencia                                                     |
| ------ | --------------------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| S      | Suplantar el origen de un correo o SMS de seguridad | Proveedor configurado por el operador; plantillas fijas                            | `AS/src/modules/notifications/templates.spec.ts`              |
| I      | Filtrar destinatarios o códigos                     | Ledger con destinatario enmascarado, sin texto ni códigos                          | `AS/src/modules/notifications/notification.providers.spec.ts` |
| D      | Caída de un proveedor                               | Failover con circuit breaker por proveedor                                         | `AS/src/modules/notifications/failover-sender.spec.ts`        |
| T      | Abusar del envío (SMS pumping)                      | Rate limit estricto y cooldown entre reenvíos; captcha en los formularios públicos | `AS/test/e2e/mfa.e2e-spec.ts`                                 |
| I      | Credenciales de proveedores en la consola           | Solo nombre y estado del circuito                                                  | `AS/test/e2e/admin-platform.e2e-spec.ts`                      |

## kustomize y despliegue

| STRIDE | Amenaza                                      | Control                                                                                | Evidencia                                    |
| ------ | -------------------------------------------- | -------------------------------------------------------------------------------------- | -------------------------------------------- |
| T      | Imagen alterada o con tag móvil              | Tag por versión y SHA, nunca `latest` en prod; SBOM y firma cosign                     | `.github/workflows/release.yml`              |
| I      | Secretos en manifiestos                      | Secrets desde ExternalSecrets/Vault; `secret.example.yaml` solo de ejemplo             | `.github/workflows/ci-deploy.yml`            |
| E      | Contenedor con privilegios                   | `runAsNonRoot`, `readOnlyRootFilesystem`, `drop ALL`, `seccompProfile: RuntimeDefault` | `.github/workflows/ci-deploy.yml`            |
| D      | Un pod sin límites agota el nodo             | Requests y limits obligatorios, HPA, PDB                                               | `.github/workflows/ci-deploy.yml`            |
| T      | Migraciones incompatibles durante el rolling | Job separado y expand/contract (`docs/OPERATIONS.md`)                                  | `AS/test/integration/migrations.int-spec.ts` |
| I      | Tráfico lateral                              | NetworkPolicy default-deny con egress mínimo                                           | `deploy/k8s/base/networkpolicy.yaml`         |
| E      | Vulnerabilidades de la imagen base           | Trivy en CI; decisión pendiente del dueño sobre la base distroless                     | `.github/workflows/security.yml`             |

## Riesgos aceptados y fuera de alcance

- Compromiso del navegador del usuario o de su dispositivo (malware con control total).
- Compromiso de la master key con la base: se mitiga con custodia por shares y rotación (runbook en `docs/OPERATIONS.md`), no se elimina.
- Un IdP federado malicioso con `trust_idp_amr`: es una decisión por fuente, auditada.
- Denegación de servicio volumétrica en la red: se delega en el ingress y el proveedor.
