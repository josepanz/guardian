# java-maven-boot2: Spring Boot 2.7 con Maven

Servicio mínimo con `guardian-spring-boot2-starter` (Java 8+, Boot 2.7, `javax.servlet`).

## Requisitos

- Artefactos de guardian en el repositorio local de Maven. Desde `java/` en la raíz del repo:

  ```bash
  JAVA_HOME=<jdk 21> ./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2
  ```

  Publica `io.github.josepanz.guardian:*:0.0.0-SNAPSHOT` en `~/.m2`. Con una versión publicada en GitHub Packages, ver `docs/install-java.md`.

- JDK 8 a 17 (Boot 2.7). En CI (`ci-java.yml`, job `examples`) este ejemplo se compila con JDK 17.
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

## API key GAK-1 verificada en el auth-server

El servicio no conoce la master key: delega en `POST /v1/credentials/verify` (modo remoto, el default de `guardian.credentials.mode`; ver `spec/CREDENTIAL-VERIFY.md`). El resultado positivo se cachea hasta 60 s y el feed de revocaciones (SSE con polling de respaldo) lo invalida al instante. Si el auth-server no responde, la request se rechaza (401/503), nunca se acepta.

Variables obligatorias: `GUARDIAN_VALIDATOR_ID` y `GUARDIAN_VALIDATOR_SECRET` (API Client de este servicio con los scopes `credentials:verify` y `credentials:read`). Opcionales: `GUARDIAN_VERIFY_URL` (default `http://localhost:3000/v1/credentials/verify`) y `GUARDIAN_API_KEY_PREFIX` (default `gdn`). El secreto va por variable de entorno, nunca en el repositorio.

```bash
export GUARDIAN_VALIDATOR_ID=svc-example GUARDIAN_VALIDATOR_SECRET=<secreto del validador>
curl -i http://localhost:8081/exports -H "x-api-key: $API_KEY"
```

`/exports` exige el scope `exports:read` en la key. Con una key revocada o inexistente responde 401. Los tokens con `cnf` (DPoP) se verifican: el cliente envía `Authorization: DPoP <token>` y la cabecera `DPoP`.
