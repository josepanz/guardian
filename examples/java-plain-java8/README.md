# java-plain-java8: Java 8 plano, sin Spring

Dos programas con las librerías de guardian sobre Java 8:

- `ServerMain`: Jetty 9.4 embebido con `GuardianFilter` de `guardian-servlet-javax`. Verifica Bearer JWT contra la JWKS del auth-server (puerto 8082).
- `ClientMain`: `guardian-client` con la estrategia `clientCredentials` (token cacheado y renovado antes de vencer) que llama al servidor.

## Requisitos

- Artefactos en el repositorio local de Maven: desde `java/`, `./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2` (con JDK 21; publica `0.0.0-SNAPSHOT`).
- JDK 8 o superior para compilar y correr.
- Un auth-server de guardian (el del `docker compose` del repo).

## Compilar y correr

```bash
./gradlew build
./gradlew run                                   # servidor en :8082
GUARDIAN_CLIENT_SECRET=<secreto> ./gradlew runClient
```

Variables: `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE`, `GUARDIAN_JWKS_URI`, `GUARDIAN_TOKEN_URL`, `GUARDIAN_CLIENT_ID`, `GUARDIAN_CLIENT_SECRET`, `TARGET_URL`. El secreto nunca va en el código.

## Más ejemplos de la guía

- `CoreOnlyMain` (`./gradlew runCore`): solo `guardian-core`, sin auth-server. Deriva claves GKD-1, firma y verifica un JWT ES256, emite y valida una API key GAK-1, firma y verifica un request GRS-1 y un JWS híbrido ES256 + ML-DSA-65.
- `RemoteServerMain` (`./gradlew runRemote`, puerto 8083): verificación remota de credenciales (`api_key`, `basic`, `grs1`) con `RemoteCredentialClient` y `RevocationFeed`. Variables: `GUARDIAN_VALIDATOR_ID`, `GUARDIAN_VALIDATOR_SECRET` y, opcional, `GUARDIAN_VERIFY_URL`.
- `M2mClientMain` (`./gradlew runM2m`): cliente M2M con `GUARDIAN_API_KEY` (GAK-1) o con firma GRS-1 (`GUARDIAN_GRS1_KID` y `GUARDIAN_GRS1_SEED_HEX`).
- `OkHttpClientMain`: el interceptor `GuardianOkHttpInterceptor` de `guardian-client` sobre un `OkHttpClient` (OkHttp 3.14.9). Solo compila; apunta a `auth.example.com`.
