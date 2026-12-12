# Comando: security-review

Revisión de seguridad del cambio contra ASVS L2, OWASP API Top 10 y RFC 9700.

## Uso

`security-review [rama | endpoint | módulo]`.

## Pasos

1. Listar la superficie nueva o modificada: rutas, guards, DTO, jobs, adapters de proveedores, configuración de despliegue.
2. Para cada ruta: permiso declarado (`@RequirePermissions` o `@Public`), rate limit, validación de entrada con whitelist, respuesta de error genérica, ownership con 404.
3. Para flujos OAuth: PKCE S256, `redirect_uri` exacto, grants prohibidos ausentes, rotación y reuso atómico del refresh, `aud` e `iss` validados, DPoP o mTLS si el cliente lo exige.
4. Para criptografía: ejecutar el agente `crypto-reviewer`.
5. Para sesión web: cookies `__Host-`/`__Secure-`, CSRF double-submit, CORS con allowlist, CSP y `frame-ancestors`.
6. Para integraciones: allowlist anti-SSRF, timeouts, circuit breaker, errores del tercero no reenviados.
7. Secretos y PII: buscar secretos en el diff (`git diff | grep -iE "secret|token|password|key"` como punto de partida), logs con PII, fixtures con datos reales.
8. Dependencias: nuevas o actualizadas, justificación, `pnpm audit` y revisión de licencias.

## Salida

Tabla `id | severidad | ubicación | descripción | impacto | remediación`, ordenada por severidad, y la lista de controles verificados sin hallazgos.
