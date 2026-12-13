# java-m2m-boot3: microservicio que expone y consume M2M

Servicio de Spring Boot 3 (Java 17+) con `guardian-spring-boot3-starter` y `guardian-client`.

- **Expone** `GET /reports`, protegido con el scope `reports:read`. Acepta un JWT del auth-server, una API key GAK-1 (`x-api-key`), `Authorization: Basic` con un secreto `gcs1_` o un request firmado GRS-1. Las tres últimas las verifica el auth-server (`guardian.credentials.verify-url`), así que el servicio no conoce master keys.
- **Consume** el servicio de inventario con `GuardianHttpClient`: client credentials con token cacheado (por defecto) o firma GRS-1 Ed25519 si se define `M2M_GRS1_KID`.

## Requisitos

- Artefactos en el repositorio local de Maven: desde `java/`, `./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2` (con JDK 21; publica `0.0.0-SNAPSHOT`).
- JDK 17 o superior y un auth-server de guardian.

## Compilar y correr

```bash
./gradlew build
GUARDIAN_VALIDATOR_ID=reports-validator GUARDIAN_VALIDATOR_SECRET=<secreto> \
M2M_CLIENT_SECRET=<secreto> ./gradlew bootRun
```

Variables: `GUARDIAN_VALIDATOR_ID` y `GUARDIAN_VALIDATOR_SECRET` (obligatorias: API Client del servicio con scope `credentials:verify`), `M2M_CLIENT_ID`, `M2M_CLIENT_SECRET`, `INVENTORY_URL`, `GUARDIAN_TOKEN_URL`, `M2M_GRS1_KID`, `M2M_GRS1_SEED_HEX`, `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE`, `GUARDIAN_JWKS_URI`, `GUARDIAN_VERIFY_URL`. Los secretos nunca van en el repositorio.
