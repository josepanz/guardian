# Comando: add-grant

Agrega un grant OAuth al `auth-server`.

## Antes de empezar

- Los grants `implicit` y `password` están **prohibidos**; no se agregan.
- Permitidos hoy: `authorization_code` (PKCE S256 obligatorio), `client_credentials`, `refresh_token`, `token-exchange` (RFC 8693) y `jwt-bearer` (RFC 7523). Otro grant exige propuesta en `openspec/`.

## Pasos

1. Propuesta corta en `openspec/` con el RFC de referencia, parámetros, errores y riesgos.
2. Implementar el handler siguiendo el template method de grants: validar cliente, validar parámetros (DTO con `whitelist` y `forbidNonWhitelisted`), autorizar, emitir y auditar.
3. Registrar el grant en el módulo de tokens y en `grant_types_supported` de los documentos `/.well-known/*`; habilitarlo **por cliente** (deny por defecto).
4. Autenticación de cliente según el tipo permitido (`client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth`, `gak1_api_key`).
5. Rate limit en el endpoint (por IP, credencial y cuenta) y errores OAuth genéricos.
6. Tokens emitidos con las claims de `TOKENS.md` (`iss sub aud exp iat nbf jti sid tid client_id scope amr acr auth_time`, y `cnf` si hay DPoP o mTLS).
7. Tests: camino feliz, un negativo por validación, cliente no habilitado, reuso del código o token, y una prueba e2e. Actualizar el test anti-BFLA si se agregaron rutas.
8. Documentar en `docs/` y en CHANGELOG vía conventional commit (`feat(auth-server): ...`).

## Checklist de salida

PKCE S256, `redirect_uri` exacto, `aud` e `iss` validados, uso único de códigos, auditoría registrada, sin secretos en logs.
