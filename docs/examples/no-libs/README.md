# Validar tokens de guardian sin las librerías de guardian

Un mini proyecto por lenguaje, cada uno con su manifiesto fijando versiones exactas, que verifica un access token
de guardian con **solo librerías estándar del lenguaje o de su ecosistema OIDC/JWT**. Todos hacen lo mismo:

- `alg` en lista cerrada (`ES256`, `RS256`), nunca `none` ni `HS*`; `typ` = `at+jwt`.
- `iss` exacto (`https://auth.example.com`) y `aud` = el recurso (`https://api.example.com`).
- `exp`/`nbf` con tolerancia de reloj de 30 s.
- JWKS en caché y, ante un `kid` desconocido, refresco limitado (una vez cada 30 s).
- `permissions` (403 si falta) y `acr` (401 `insufficient_user_authentication` para step-up, RFC 9470).
- Un token con `cnf` (atado a DPoP o mTLS) se rechaza: estos ejemplos no validan la prueba de posesión.

La explicación completa está en [docs/guide/10-modos-de-integracion.md, sección 10.8](../../guide/10-modos-de-integracion.md#108-validar-tokens-sin-las-librerías-de-guardian).

| Lenguaje | Carpeta               | Librería                                               | Verificación en CI                            |
| -------- | --------------------- | ------------------------------------------------------ | --------------------------------------------- |
| Node     | [`node/`](./node)     | `jose` 6.3.1                                           | `tsc` + `node --test` (8 pruebas)             |
| Java 17  | [`java/`](./java)     | `nimbus-jose-jwt` 10.3                                 | `mvn compile`                                 |
| Go       | [`go/`](./go)         | `golang-jwt/jwt/v5` 5.4.0 + `keyfunc/v3` 3.9.2         | `go vet`, `go build`, `go test`               |
| Python   | [`python/`](./python) | `PyJWT[crypto]` 2.15.1                                 | `compileall` + `unittest` (9 pruebas)         |
| .NET 8   | [`dotnet/`](./dotnet) | `Microsoft.AspNetCore.Authentication.JwtBearer` 8.0.34 | `dotnet build`                                |
| Dart     | [`dart/`](./dart)     | `jose` 0.3.8 + `shelf` 1.4.3                           | `dart pub get` + `dart analyze --fatal-infos` |

El workflow [`docs-snippets.yml`](../../../.github/workflows/docs-snippets.yml) los compila en cada cambio de `docs/**`.
