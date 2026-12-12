# Comando: add-identity-source

Agrega una fuente de identidad (`IdentitySource`, strategy configurable por tenant) al `auth-server`.

## Fuentes existentes

`internal`, `oidc-federation`, `ldap` (con `ldapts`), `remote-verifier` y `trusted-issuer`.

## Pasos

1. Propuesta en `openspec/`: qué sistema externo es, qué credenciales maneja, qué claims aporta y qué datos de usuario se aprovisionan.
2. Implementar la interfaz `IdentitySource` (autenticar, resolver sujeto y claims, aprovisionar JIT); un archivo por fuente con comentario de cabecera (strategy y por qué).
3. Configuración por tenant validada con DTO; secretos de la fuente cifrados con GEE-1 (`<tabla>.<columna>`).
4. Llamadas salientes con timeout, circuit breaker y allowlist de hosts (anti-SSRF). Si el integrador no está bajo nuestro control, firmar con GRS-1 y exigir respuesta firmada.
5. Aprovisionamiento JIT con rulesets allow/deny por email o dominio (`equals | suffix | glob | regex`); las regex corren con RE2.
6. Errores del tercero **nunca** se reenvían; se devuelven genéricos y se registran con `traceId`.
7. Guardian emite **sus** tokens; mapear solo los claims de una lista permitida.
8. Tests con el tercero simulado: éxito, credenciales inválidas, timeout, respuesta con firma alterada, claim inesperado y usuario denegado por ruleset.
9. Auditar el login y el aprovisionamiento.

## Checklist de salida

Fallo cerrado ante configuración ausente, sin PII en logs, rate limit en el endpoint de autenticación, documentación en `docs/`.
