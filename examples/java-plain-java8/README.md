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
