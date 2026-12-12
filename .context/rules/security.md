# Regla: seguridad

Checklist obligatorio para cualquier endpoint, guard, middleware o job. Referencias: OWASP ASVS 4.0 nivel 2, OWASP API Security Top 10 (2023) y OAuth 2.0 Security BCP (RFC 9700).

## ASVS L2 (lo que más importa acá)

- **V2 Autenticación:** contraseñas con Argon2id; política NIST 800-63B (12 a 128 caracteres, sin composición forzada, chequeo contra filtradas, sin vencimiento salvo config); lockout progresivo por cuenta e IP; MFA (TOTP, OTP email/SMS, WebAuthn, recuperación); respuesta idéntica para usuario inexistente.
- **V3 Sesión:** cookies `__Host-gdn_at` y `__Secure-gdn_rt` con `HttpOnly`, `Secure` y `SameSite=Strict`; refresh rotativo con detección de reuso atómica (`updateMany where usedAt is null`; si `count = 0`, se revoca la familia); TTL absoluto y de inactividad; tokens nunca en `localStorage`.
- **V4 Control de acceso:** permiso explícito por endpoint; deny por defecto; ownership verificado en servidor.
- **V5 Validación:** `class-validator` con `whitelist` y `forbidNonWhitelisted`; regex del usuario con RE2 (anti-ReDoS); tamaños máximos de body y de campos.
- **V6 Criptografía:** ver `crypto.md`.
- **V7 Errores y logs:** logs estructurados con `traceId`, sin PII ni secretos; errores genéricos hacia afuera, nunca el error de un IdP externo.
- **V8 Datos:** cifrado en reposo con GEE-1 para secretos de TOTP y claves privadas; el secreto de una credencial se muestra una sola vez.
- **V9 Comunicación:** TLS obligatorio fuera de localhost; HSTS; grupo híbrido `X25519MLKEM768` donde esté disponible.
- **V13 API:** CORS con allowlist por cliente, jamás reflejar el origen con credenciales; CSRF double-submit firmado más validación de `Origin` y `Sec-Fetch-Site`.
- **V14 Configuración:** headers con helmet y CSP estricta; contenedores sin root y con filesystem de solo lectura; `frame-ancestors` por sitio, nunca `*`.

## OWASP API Top 10 (2023) aplicado

| Riesgo                         | Control en guardian                                                                         |
| ------------------------------ | ------------------------------------------------------------------------------------------- |
| API1 BOLA                      | "No existe" y "no es tuyo" responden ambos 404; test por recurso                            |
| API2 Autenticación rota        | Rate limit en todos los endpoints de autenticación; lockout; MFA                            |
| API3 Propiedades expuestas     | DTO de salida explícitos; whitelist de entrada                                              |
| API4 Consumo de recursos       | Rate limit por IP, credencial y cuenta (Redis); límites de payload                          |
| API5 BFLA                      | `@RequirePermissions` o `@Public` en cada ruta; test e2e que recorre todas las rutas        |
| API6 Flujos sensibles          | Captcha escalonado; maker-checker opcional para cambios de admin                            |
| API7 SSRF                      | Allowlist de hosts para JWKS, `remote-verifier` y webhooks; sin redirecciones a IP privadas |
| API8 Configuración             | Kill-switches con warning y métrica; sin defaults inseguros                                 |
| API9 Inventario                | OpenAPI generado; sin endpoints de debug en prod                                            |
| API10 Consumo inseguro de APIs | Validar y limitar respuestas de IdP y verificadores remotos; timeouts y circuit breaker     |

## RFC 9700 (OAuth 2.0 Security BCP)

- PKCE **S256 obligatorio** en `authorization_code`; `plain` rechazado.
- `implicit` y `password` **prohibidos**.
- Coincidencia exacta de `redirect_uri`; sin comodines.
- Refresh tokens rotativos o ligados al emisor (DPoP o mTLS) para clientes públicos.
- Códigos de autorización de un solo uso y corta vida; reuso revoca lo emitido.
- `iss` en la respuesta de autorización; validación de `aud` y `iss` en todos los tokens.
- Cliente confidencial: `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth` (detrás de proxy de confianza) o `gak1_api_key`.
- Token exchange y `jwt-bearer` solo contra emisores registrados con restricciones de `iss`, `aud`, algoritmos y claims.

## Reglas de proceso

1. Fallo cerrado ante configuración ausente.
2. Secretos solo por variables de entorno o gestor de secretos; nunca en código, fixtures, ejemplos ni logs. Los ejemplos usan valores obviamente falsos.
3. Proxies de confianza explícitos (CIDR) para leer `X-Forwarded-For`.
4. Todo cambio sensible deja registro en la cadena de auditoría append-only.
5. Genericidad: sin nombres de empresas ni dominios reales. Chequeo de DoD: el grep de términos vetados definido en la DoD de la oleada 0 del WORKPLAN no devuelve resultados fuera de `docs/WORKPLAN.md`.
6. Dependencias: `pnpm audit`, OWASP Dependency-Check y dependency-review en PR; sin versiones `latest`.

## Cómo revisar

Usar el comando `security-review` y el agente `security-auditor`. Modelo de amenazas con el comando `threat-model`.
