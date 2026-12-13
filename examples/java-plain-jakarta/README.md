# java-plain-jakarta: servlet jakarta sin Spring

`GuardianFilter` de `guardian-servlet-jakarta` (Java 11+, Tomcat 10+, Jetty 11+) en un Jetty 11 embebido, sin Spring. Verifica Bearer JWT contra la JWKS del auth-server (puerto 8084) y aplica reglas por ruta: scope `items:read` en `/items/**` y permiso `transfers:create` con step-up (`acr` 2, autenticación de menos de 300 s) en `/transfers/**`.

## Requisitos

- Artefactos en el repositorio local de Maven: desde `java/`, `./gradlew publishToMavenLocal -Pversion=0.0.0-SNAPSHOT --max-workers=2` (con JDK 21; publica `0.0.0-SNAPSHOT`).
- JDK 11 o superior.
- Un auth-server de guardian (el del `docker compose` del repo).

## Compilar y correr

```bash
./gradlew build
./gradlew run   # servidor en :8084
```

Variables: `GUARDIAN_ISSUER`, `GUARDIAN_AUDIENCE`, `GUARDIAN_JWKS_URI`.

`GuardianContextListener` muestra el registro del filtro en un Tomcat 10+ (o cualquier contenedor) sin Jetty embebido: se agrega por código con `ServletContext.addFilter`, porque el `<filter-class>` del `web.xml` exige un constructor sin argumentos que `GuardianFilter` no tiene.
