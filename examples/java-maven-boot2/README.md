# java-maven-boot2: Spring Boot 2.7 con Maven

Servicio mínimo con `guardian-spring-boot2-starter` (Java 8+, Boot 2.7, `javax.servlet`).

## Requisitos

- Artefactos de guardian en el repositorio local de Maven. Desde `java/` en la raíz del repo:

  ```bash
  JAVA_HOME=<jdk 21> ./gradlew publishToMavenLocal --max-workers=2
  ```

  Publica `io.github.josepanz.guardian:*:0.0.0-SNAPSHOT` en `~/.m2`. Con una versión publicada en GitHub Packages, ver `docs/install-java.md`.

- JDK 8 a 17 (Boot 2.7).
- Un auth-server de guardian (el del `docker compose` del repo). Las URLs se pisan con variables de entorno: `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE`, `GUARDIAN_JWKS_URI`.

## Compilar y correr

```bash
./mvnw -q package          # compila y empaqueta
./mvnw spring-boot:run     # arranca en :8081
```

Probar con un access token del auth-server:

```bash
curl -i http://localhost:8081/items -H "Authorization: Bearer <access_token>"
```

Sin token responde 401; con un token sin el scope `items:read`, 403; `/transfers` exige `acr` 2 y responde 401 con `WWW-Authenticate` (RFC 9470) si el token no lo tiene.
